.ERASE

.SUFFIXES:
.SUFFIXES: .exe .obj .c

CC = wcc386
CFLAGS = -zq -wx -we -bm

LINK = wlink
LFLAGS = option quiet, map

!ifdef RELEASE
CFLAGS += -d0 -oaxt
!else
CFLAGS += -d2 -DDEBUG
LFLAGS += debug watcom all
!endif

RM = rm -f

.c.obj:
     $(CC) $(CFLAGS) -fo=$@ $[@

all: .SYMBOLIC kfixkey.exe

kfixkey.exe: kfixkey.obj
    $(LINK) $(LFLAGS) system os2v2 name $@ file { kfixkey.obj }

clean: .SYMBOLIC
    $(RM) *.map
    $(RM) *.obj
    $(RM) *.exe
