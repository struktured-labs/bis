#!/bin/bash
# Headless Azahar session driver (private Xvfb, WAYLAND unset). usage:
#  sess.sh start <label> <ips|none> <home_src> <dnum> [gdb]   ; sess.sh key <dnum> <key> [holdms] ; sess.sh down/up <dnum> <key> ; sess.sh shot <dnum> <file> ; sess.sh stop <dnum>
set -u
ROMNAME="Mario & Luigi - Bowser's Inside Story + Bowser Jr.'s Journey (Europe) (En,Fr,De,Es,It).3ds"
T=$HOME/projects/bis/tmp/issue1/stock; FF=$HOME/projects/bis/tmp/eur125
cmd=$1; shift
case $cmd in
start)
  L=$1; IPS=$2; HS=$3; DN=$4; G=${5:-}
  H=$FF/home_$L; O=$FF/out/$L; rm -rf $H $O; mkdir -p $H/.config $H/.local/share/azahar-emu $O
  cp -a $HS/.config/azahar-emu $H/.config/
  for d in nand sdmc sysdata; do cp -a $HS/.local/share/azahar-emu/$d $H/.local/share/azahar-emu/; done
  [ -n "${SAVES:-}" ] && { SD=$(ls -d "$H/.local/share/azahar-emu/sdmc/Nintendo 3DS"/*/*/title/00040000/001d1500/data/00000001); rm -f "$SD"/*; cp $SAVES/* "$SD/"; }
  M=$H/.local/share/azahar-emu/load/mods/00040000001D1500/exefs; mkdir -p $M
  [ "$IPS" != none ] && cp $IPS $M/code.ips && sha256sum $M/code.ips > $O/ips.sha256
  C=$H/.config/azahar-emu/qt-config.ini
  sed -i -e "s/^graphics_api=.*/graphics_api=1/" -e "s/^graphics_api\\\\default=.*/graphics_api\\\\default=false/" -e "s/^volume=.*/volume=0/" -e "s/^volume\\\\default=.*/volume\\\\default=false/" -e "s/^confirmClose=.*/confirmClose=false/" $C
  if [ -n "$G" ]; then sed -i -e "s/^use_gdbstub=.*/use_gdbstub=true/" -e "s/^use_gdbstub\\\\default=.*/use_gdbstub\\\\default=false/" -e "s/^gdbstub_port=.*/gdbstub_port=$G/" -e "s/^gdbstub_port\\\\default=.*/gdbstub_port\\\\default=false/" $C
  else sed -i -e "s/^use_gdbstub=.*/use_gdbstub=false/" $C; fi
  [ -e /tmp/.X11-unix/X$DN ] && { echo "display $DN in use"; exit 1; }
  Xvfb :$DN -screen 0 1280x1024x24 -nolisten tcp >/dev/null 2>&1 & echo $! > $FF/xvfb_$DN.pid; sleep 2
  cd $O; setsid env -u WAYLAND_DISPLAY HOME=$H DISPLAY=:$DN QT_QPA_PLATFORM=xcb SDL_AUDIODRIVER=dummy $T/squashfs-root/usr/bin/azahar "$HOME/projects/bis/roms/$ROMNAME" >emu.log 2>&1 < /dev/null & echo $! > $FF/emu_$DN.pid
  echo started $L pid $(cat $FF/emu_$DN.pid);;
win) DN=$1; DISPLAY=:$DN xdotool search --onlyvisible --pid $(cat $FF/emu_$DN.pid) --name Azahar 2>/dev/null | head -1;;
key) DN=$1; K=$2; MS=${3:-120}; W=$($0 win $DN); DISPLAY=:$DN xdotool windowfocus $W 2>/dev/null; DISPLAY=:$DN xdotool keydown $K; sleep $(echo "$MS/1000"|bc -l); DISPLAY=:$DN xdotool keyup $K;;
down|up) DN=$1; K=$2; W=$($0 win $DN); DISPLAY=:$DN xdotool windowfocus $W 2>/dev/null; DISPLAY=:$DN xdotool key$cmd $K;;
click) DN=$1; DISPLAY=:$DN xdotool mousemove $2 $3 mousedown 1; sleep 0.15; DISPLAY=:$DN xdotool mouseup 1;;
shot) DN=$1; F=$2; DISPLAY=:$DN xwd -root -silent | convert xwd:- $F; convert $F -crop 520x30+440+733 +repage -resize 300% - | tesseract - - 2>/dev/null | tr "\n" " "; echo;;
fps) DN=$1; DISPLAY=:$DN xwd -root -silent | convert xwd:- -crop 520x30+440+733 +repage -resize 300% - | tesseract - - 2>/dev/null | tr "\n" " "; echo;;
stop) DN=$1; kill $(cat $FF/emu_$DN.pid) 2>/dev/null; sleep 2; kill -9 $(cat $FF/emu_$DN.pid) 2>/dev/null; kill $(cat $FF/xvfb_$DN.pid) 2>/dev/null; rm -f $FF/emu_$DN.pid; echo stopped;;
ffi) DN=$1; DISPLAY=:$DN xwd -root -silent | convert xwd:- -format "%[pixel:p{782,717}] %[pixel:p{760,710}]" info:; echo;;
esac
