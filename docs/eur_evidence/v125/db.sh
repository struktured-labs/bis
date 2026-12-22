#!/bin/bash
# db.sh <label> <ips|none> <home_src> <dnum> <port> <mode W|R|H|T> <maxsecs> <ffc_entry> [counter 0|1]
# EUR: load slot 1 (Toad Square, Bowser), walk Up into the Dark Bowser pre-battle cutscene, run it in MODE until
# the FF-allowed flag drops (battle), then sample battle fps, hold L in battle, and (counter builds) L+SELECT in battle.
set -u; cd ~/projects/bis/tmp/eur125; L=$1; IPS=$2; HS=$3; DN=$4; P=$5; MODE=$6; SEC=$7; FE=$8; CTR=${9:-0}; S=./sess.sh
SAVES=../ff/cp_saves $S start $L $IPS $HS $DN $P >/dev/null 2>&1
O=out/$L; sleep 45
K(){ $S key $DN $1 ${2:-250}; sleep ${3:-3}; }
sleep 15; K a 250 3.5; K a 250 3.5; K a 250 3.5; K t 200 0.8; K a 250 10; $S shot $DN $O/field.png > $O/field_ocr.txt; ./ser.sh $DN $O field 10 >> $O/log.txt
$S key $DN Up 12000; sleep 1
cat > $O/mon.gdb <<G
set architecture arm
set pagination off
target remote 127.0.0.1:$P
break *$FE
continue
printf "MON st=%d allow=%d f6=%d\n", *(unsigned char*)(\$r0+4), *(unsigned char*)(\$r0+5), *(unsigned char*)(\$r0+6)
delete
detach
G
export DISPLAY=:$DN; W=$($S win $DN); xdotool windowfocus $W 2>/dev/null
[ $MODE = H ] && xdotool keydown m
[ $MODE = R ] && xdotool keydown w
[ $MODE = T ] && { xdotool keydown m; sleep 0.15; xdotool keyup m; }
mkdir -p $O/f; T0=$(date +%s); i=0; last=0
while :; do
  now=$(date +%s); t=$((now-T0)); [ $t -ge $SEC ] && { echo "TIMEOUT t=$t" >> $O/log.txt; break; }
  if [ $MODE = W ] || [ $MODE = R ]; then xdotool keydown a; sleep 0.15; xdotool keyup a; fi
  if [ $((t-last)) -ge 2 ]; then last=$t; i=$((i+1)); n=$(printf %03d $i)
    m=$(timeout 10 gdb-multiarch -q -batch -x $O/mon.gdb 2>/dev/null | grep MON)
    xwd -root -silent | convert xwd:- $O/f/$n.png; a=$(convert $O/f/$n.png -crop 520x30+440+733 +repage -resize 300% - | tesseract - - 2>/dev/null | grep -o "App: *[0-9]*")
    echo "$n t=$t $m $a" >> $O/mon.txt
    case "$m" in ""|*"allow=0"*) [ $i -gt 1 ] && { echo "END t=$t $(date +%T)" >> $O/log.txt; break; };; esac
  fi
  sleep 0.8
done
xdotool keyup m; xdotool keyup w
sleep 6; $S shot $DN $O/end.png > /dev/null
./ser.sh $DN $O battle 12 >> $O/log.txt
./ser.sh $DN $O battleL 12 q >> $O/log.txt
./ser.sh $DN $O battleafterL 8 >> $O/log.txt
if [ $CTR = 1 ]; then for k in 1 2 3; do xdotool keydown q; sleep 0.15; xdotool keydown n; sleep 0.25; xdotool keyup n; sleep 0.1; xdotool keyup q; sleep 1.5; xwd -root -silent | convert xwd:- $O/btog$k.png; convert $O/btog$k.png -crop 40x28+808+251 +repage -scale 400% $O/btog${k}_ctr.png; done; fi
$S stop $DN > /dev/null
cd $O; for x in f/*.png; do convert $x -crop 860x540+210+228 +repage -resize 50% $x; done
echo done $L; cat log.txt; tail -3 mon.txt
