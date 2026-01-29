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
#include <io.h>
#include <process.h>

#define KFIXKEY_PIPE_NAME  "\\PIPE\\KFIXKEY"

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

static int m_detached = 0;
static int m_logfile = 0;
static volatile int m_testmode = 0;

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

        dprintf("char = %3d, scan = %3d, status = %02x, state = %04x, mf = %04x, ddf = %02x\n",
                pkt.key.chChar, pkt.key.chScan, pkt.key.fbStatus,
                pkt.key.fsState, pkt.monflags, pkt.ddflags );
        dprintf("%s%s%s\n", ( pkt.ddflags & DDF_KEYBREAK )
                                ? "KEYBREAK " : "",
                            ( pkt.ddflags & DDF_SECONDARY )
                                ? "SECONDARY " : "",
                            ( pkt.ddflags & DDF_UNDEFKEY ) == DDF_UNDEFKEY
                                ? "UNDEFKEY " : "");

        if(( pkt.ddflags & DDF_UNDEFKEY ) == DDF_UNDEFKEY )
        {
            if( pkt.key.chScan == 0x5B      /* Left Windows key */
                || pkt.key.chScan == 0x5C   /* Right Windows key */
                || pkt.key.chScan == 0x5D ) /* Context Menu key */
            {
                pkt.ddflags &= ~DDF_UNDEFKEY;

                pkt.key.chChar = 0;
                pkt.key.fbStatus = ST_EXTENDED_KEY | ST_FINAL_INTERIM_OFF;
                pkt.key.bNlsShift = 0;
                /* preserve shift key status flag in pkt.key.fsState */

                switch( pkt.key.chScan )
                {
                    case 0x5B:
                        pkt.key.chScan = 0x7E;  /* Left Windows key */
                        break;

                    case 0x5C:
                        pkt.key.chScan = 0x7F;  /* Right Windows key */
                        break;

                    case 0x5D:
                        pkt.key.chScan = 0x7C;  /* Context Menu key */
                        break;
                }

                pkt.monflags = MAKEUSHORT( LOBYTE( pkt.monflags ),
                                           pkt.key.chScan
                                           | (( pkt.ddflags & DDF_KEYBREAK )
                                              ? 0x80 : 0 ));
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
        {
            /* TODO: Reload configuration */
        }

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
