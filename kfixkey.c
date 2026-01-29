/*
 * kfixkey : Allow to use undefined keys such as Windows key
 *
 * Copyright (C) 2026 KO Myung-Hun <komh78@gmail.com>
 *
 * This program is free software. It comes without any warranty, to
 * the extent permitted by applicable law. You can redistribute it
 * and/or modify it under the terms of the Do What The Fuck You Want
 * To Public License, Version 2, as published by Sam Hocevar. See
 * http://www.wtfpl.net/ for more details.
 */
#define INCL_DOS
#define INCL_DOSERRORS
#define INCL_KBD
#include <os2.h>

#include <stdio.h>
#include <string.h>
#include <io.h>
#include <process.h>

#define KFIXKEY_PIPE_NAME  "\\PIPE\\KFIXKEY"
#define KFIXKEY_CFG_NAME   "KFIXKEY.CFG"

#define PM_SESSION_ID   1

#define MONREG_DEFAULT 0x0000
#define MONREG_FIRST   0x0001
#define MONREG_LAST    0x0002

#define MON_WAIT    0x00
#define MON_NOWAIT  0x01

#define DDF_SHIFTKEY            0x0007
#define DDF_PAUSEKEY            0x0008
#define DDF_PSEUDOPAUSEKEY      0x0009
#define DDF_WAKEUPKEY           0x000A
#define DDF_ACCENTKEY           0x0010
#define DDF_BREAKKEY            0x0011
#define DDF_PSEUDOBREAKKEY      0x0012
#define DDF_PRINTSCREENKEY      0x0013
#define DDF_PRINTECHOKEY        0x0014
#define DDF_PSEUDOPRINTECHOKEY  0x0015
#define DDF_PRINTFLUSHKEY       0x0016
#define DDF_UNDEFKEY            0x003F

#define DDF_KEYBREAK            0x0040
#define DDF_SECONDARY           0x0080
#define DDF_MULTITAKE           0x0100
#define DDF_ACCENTED            0x0200

#define ST_SHIFT_WITHOUT_CHAR      0x01
#define ST_EXTENDED_KEY            0x02
#define ST_IMM_CONVERSION_REQ      0x20
#define ST_BIT6_7                  ( 0x80 | 0x40 )
#define ST_UNDEFINED               0x00
#define ST_FINAL_INTERIM_OFF       0x40
#define ST_INTERIM                 0x80
#define ST_FINAL_INTERIM_ON        ( 0x80 | 0x40 )

#pragma pack( 2 )
typedef struct tagMONIN
{
  USHORT    cb;
  BYTE      reserved[ 18 ];
  BYTE      buffer[ 108 ];
} MONIN, *PMONIN;

typedef struct tagMONOUT
{
  USHORT    cb;
  UCHAR     reserved[ 18 ];
  BYTE      buffer[ 108 ];
} MONOUT, *PMONOUT;

typedef struct tagKEYPACKET
{
   USHORT     monflags;
   KBDKEYINFO key;
   USHORT     ddflags;
} KEYPACKET, *PKEYPACKET;
#pragma pack()

typedef struct tagMONITORARGS
{
    MONIN   in;
    MONOUT  out;
} MONITORARGS, *PMONITORARGS;

#define MAX_NAME_LEN 32

typedef struct tagKEYELEMENT
{
    char name[ MAX_NAME_LEN + 1 ];  /* key name */
    int  raw;                       /* raw scan code */
    int  fixed;                     /* fixed scan code */
} KEYELEMENT, *PKEYELEMENT;

static int m_detached = 0;
static int m_logfile = 0;
static volatile int m_testmode = 0;
static volatile int m_reload = 1;

#define MAX_KEY_ELEMENTS 128
static KEYELEMENT m_keyelms[ MAX_KEY_ELEMENTS + 1 ];
static int m_keycnt = 0;

#define dprintf( ... )                                      \
{                                                           \
    if( !m_detached )                                       \
        fprintf( stderr, __VA_ARGS__ );                     \
    else if( m_logfile )                                    \
    {                                                       \
        FILE *dprintf_fp = fopen("\\kfixkey.log", "at");    \
        fprintf( dprintf_fp, __VA_ARGS__ );                 \
        fclose( dprintf_fp );                               \
    }                                                       \
}

static void loadconfig( void )
{
    char cfgpath[ PATH_MAX ];
    FILE *fp;

    *strrchr( _cmdname( cfgpath ), '\\') = '\0';
    strcat( cfgpath, "\\" KFIXKEY_CFG_NAME );

    dprintf("Loading %s...\n", cfgpath );

    fp = fopen( cfgpath, "rt");
    if( fp != NULL )
    {
        char buf[ 8192 ];
        char *p;

        m_keycnt = 0;

        while( m_keycnt < MAX_KEY_ELEMENTS
               && fgets( buf, sizeof( buf ), fp ) != NULL )
        {
            for( p = buf + strlen( buf ) - 1; p >= buf; p-- )
            {
                /* remove NL and a comment starting with ';' */
                if( *p == '\n' || *p == ';')
                    *p = '\0';
            }

            p = buf;

            /* skip leading spaces or tabs */
            while( *p == ' ' || *p == '\t')
                p++;

            /* skip an empty line */
            if( *p )
            {
                PKEYELEMENT pkey = &m_keyelms[ m_keycnt ];

                pkey->raw = -1;
                pkey->fixed = -1;

                sscanf( p, "%32s %i %i",
                        pkey->name, &pkey->raw, &pkey->fixed );

                /* raw scan code was provided */
                if( pkey->raw != -1 )
                {
                    /* fixed scan code was not provided, use raw scan code */
                    if( pkey->fixed == -1 )
                        pkey->fixed = pkey->raw;

                    m_keycnt++;
                }
            }
        }

        fclose( fp );
    }

    dprintf("Loaded %d key elements.\n", m_keycnt );

    m_keyelms[ m_keycnt ].raw = -1;
}

PKEYELEMENT findkey( int raw )
{
    PKEYELEMENT pkey;

    for( pkey = &m_keyelms[ 0 ]; pkey->raw != -1; pkey++ )
    {
        if( pkey->raw == raw )
            return pkey;
    }

    return NULL;
}

static void showpkt( PKEYPACKET ppkt )
{
    dprintf("char = %3d, scan = %3d, status = %02x, state = %04x, mf = %04x, ddf = %02x\n",
            ppkt->key.chChar, ppkt->key.chScan, ppkt->key.fbStatus,
            ppkt->key.fsState, ppkt->monflags, ppkt->ddflags );

    dprintf("%s%s%s\n", ( ppkt->ddflags & DDF_KEYBREAK )
                            ? "KEYBREAK " : "",
                        ( ppkt->ddflags & DDF_SECONDARY )
                            ? "SECONDARY " : "",
                        ( ppkt->ddflags & DDF_UNDEFKEY ) == DDF_UNDEFKEY
                            ? "UNDEFKEY " : "");
}

static void monitor( void *args )
{
    PMONITORARGS pmon = args;
    KEYPACKET pkt;
    USHORT len;

    for(;;)
    {
        len = sizeof( pkt );

        if( DosMonRead(( PBYTE )&pmon->in, MON_WAIT, ( PBYTE )&pkt, &len )
            != 0 )
            break;

        if( m_testmode && pkt.key.chChar == 27/* ESC */ )
        {
            m_testmode = 0;
            break;
        }

        showpkt( &pkt );

        if( m_reload )
        {
            loadconfig();
            m_reload = 0;
        }

        if(( pkt.ddflags & DDF_UNDEFKEY ) == DDF_UNDEFKEY )
        {
            PKEYELEMENT pkey = findkey( pkt.key.chScan );

            if( pkey != NULL )
            {
                pkt.ddflags &= ~DDF_UNDEFKEY;

                pkt.key.chChar = 0;
                pkt.key.chScan = pkey->fixed;
                pkt.key.fbStatus = ST_EXTENDED_KEY | ST_FINAL_INTERIM_OFF;
                /* preserve anything else */

                pkt.monflags = MAKEUSHORT( LOBYTE( pkt.monflags ),
                                           pkt.key.chScan
                                           | (( pkt.ddflags & DDF_KEYBREAK )
                                              ? 0x80 : 0 ));

                dprintf("Fixed UNDEFKEY:\n");
                showpkt( &pkt );
            }
        }

        if( !m_testmode )
            DosMonWrite(( PBYTE )&pmon->out, ( PBYTE )&pkt, len );
    }
}

static void showusage( void )
{
    dprintf("Usage: KFIXKEY[.EXE] [/q] [/r] [/l] [/t]\n"
            "   /q: Quit KFIXKEY when KFIXKEY is running.\n"
            "   /r: Reload KFIXKEY.CFG when KFIXKEY is running.\n"
            "   /l: Log to KFIXKEY.LOG on the root.\n"
            "   /t: Test mode. Run KFIXKEY in full screen mode.\n");
}

int main( int argc, char *argv[])
{
    PPIB ppib;
    int quit = 0;
    int reload = 0;
    HPIPE hpipe;
    TID tid;
    HMONITOR hmon;
    MONITORARGS mon;
    int cmd;
    ULONG actual;
    ULONG rc;
    int ret = 0;

    DosGetInfoBlocks( NULL, &ppib );
    m_detached = ppib->pib_ultype == 4;

    for( cmd = 1; cmd < argc; cmd++ )
    {
        char *opt = argv[ cmd ];

        if( !( opt[ 0 ] == '/' || opt[ 0 ] == '-' )
            || !( opt[ 1 ] == 'q' || opt[ 1 ] == 'r' || opt[ 1 ] == 'l'
                  || opt[ 1 ] == 't'))
        {
            dprintf("Invalid option!!! [%s]\n", opt );
            showusage();

            return 1;
        }

        switch( opt[ 1 ])
        {
            case 'q':
                quit = 1;
                break;

            case 'r':
                reload = 1;
                break;

            case 'l':
                m_logfile = 1;
                break;

            case 't':
                m_testmode = 1;
                break;

            default:
                dprintf("Invalid option!!! [%s]\n", opt );
                showusage();

                return 1;
        }
    }

    if( quit + reload + m_testmode > 1 )
    {
        dprintf("/q, /r and /t are mutually exclusive!!!\n");
        showusage();

        return 1;
    }

    rc = DosCreateNPipe( KFIXKEY_PIPE_NAME, &hpipe, NP_ACCESS_INBOUND,
                         NP_WAIT | NP_TYPE_MESSAGE | NP_READMODE_MESSAGE | 1,
                         0, 1024, 0 );
    if( rc == 0 )
    {
        if( quit || reload )
        {
            dprintf("/q or /r should be used while KFIXKEY is running!!!\n");
            showusage();

            DosClose( hpipe );

            return 1;
        }
    }
    else if( !m_testmode )
    {
        rc = DosOpen( KFIXKEY_PIPE_NAME, &hpipe, &actual, 0, FILE_NORMAL,
                      FILE_OPEN, OPEN_ACCESS_WRITEONLY | OPEN_SHARE_DENYWRITE,
                      NULL );
        if( rc != 0 )
        {
            dprintf("Failed to open a pipe for KFIXKEY!!! rc = %ld\n ", rc );

            return 1;
        }

        if( quit || reload )
        {
            if( quit )
            {
                cmd = 'q';

                dprintf("Quiting KFIXKEY...\n");
            }
            else if( reload )
            {
                cmd = 'r';

                dprintf("Reloading KFIXKEY.CFG...\n");
            }

            DosWrite( hpipe, &cmd, 1, &actual );
        }
        else
            dprintf("KFIXKEY is already running...\n");

        DosClose( hpipe );

        return 0;
    }

    rc = DosMonOpen("KBD$", &hmon );
    if( rc != 0 )
    {
        dprintf("Failed to open a keyboard monitor!!! rc = %ld\n", rc );

        DosClose( hpipe );

        return 1;
    }

    mon.in.cb = sizeof( mon.in );
    mon.out.cb = sizeof( mon.out );

    rc = DosMonReg( hmon, ( PBYTE )&mon.in, ( PBYTE )&mon.out,
                    MONREG_LAST, m_testmode ? ( USHORT )-1 : PM_SESSION_ID );
    if( rc != 0 )
    {
        dprintf("Failed to register a keyboard monitor!!! rc = %ld\n", rc );

        DosMonClose( hmon );
        DosClose( hpipe );

        return 1;
    }

    tid = _beginthread( monitor, NULL, 1024 * 1024, &mon );

    for( rc = 0, cmd = 0; !m_testmode && rc == 0 && cmd != 'q';)
    {
        do
        {
            rc = DosConnectNPipe( hpipe );
        } while( rc == ERROR_INTERRUPT );

        if( rc != 0 )
        {
            dprintf("DosConnectNPipe() failed!!! rc = %ld\n", rc );

            ret = 1;
            goto disconnect;
        }


        rc = DosRead( hpipe, &cmd, 1, &actual );
        if( rc != 0 )
        {
            dprintf("DosRead() failed!!! rc = %ld\n", rc );

            ret = 1;
            goto disconnect;
        }

        if( cmd == 'r')
            m_reload = 1;

disconnect:
        DosDisConnectNPipe( hpipe );
    }

    while( m_testmode )
        DosSleep( 1 );

    DosMonClose( hmon );
    while( DosWaitThread( &tid, DCWW_WAIT ) == ERROR_INTERRUPT )
        /* nothing */;

    DosClose( hpipe );

    return ret;
}
