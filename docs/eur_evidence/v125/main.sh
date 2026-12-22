#!/bin/bash
# main.sh <label> <ips> <home_src> <dn> : v1.2.5 EUR: boot counter + L+SELECT x4, file select ranks, field fps/L, status ranks
set -u
cd ~/projects/bis/tmp/eur125
L=$1; IPS=$2; HS=$3; DN=$4
O=out/$L; S=./sess.sh
SAVES=../ff/cp_saves $S start $L $IPS $HS $DN >/dev/null 2>&1 || exit 1
sleep 68
export DISPLAY=:$DN
W=$($S win $DN)
xdotool windowfocus $W 2>/dev/null
ctr(){ convert $1 -crop 40x28+808+251 +repage -scale 400% $2; }
$S shot $DN $O/boot.png > $O/boot_fps.txt
ctr $O/boot.png $O/boot_ctr.png
for k in 1 2 3 4; do
  xdotool keydown q; sleep 0.15; xdotool keydown n; sleep 0.25; xdotool keyup n; sleep 0.1; xdotool keyup q
  sleep 2
  $S shot $DN $O/tog$k.png >> $O/tog_fps.txt
  ctr $O/tog$k.png $O/tog${k}_ctr.png
done
convert $O/boot_ctr.png $O/tog1_ctr.png $O/tog2_ctr.png $O/tog3_ctr.png $O/tog4_ctr.png +append $O/ctr_strip.png
./tap.sh $DN 640 605 6
$S shot $DN $O/slots.png >/dev/null
./tap.sh $DN 640 575 4
$S shot $DN $O/slot1.png > $O/slot1_fps.txt
./tap.sh $DN 640 635 5
$S shot $DN $O/mode.png >/dev/null
./tap.sh $DN 640 520 14
$S shot $DN $O/field.png > $O/field_fps.txt
sample_fps() {
  local tag=$1; local n=$2; local hold=${3:-}
  [ -n "$hold" ] && xdotool keydown $hold
  sleep 2
  local vals=""
  for i in $(seq 1 $n); do
    local f=$($S shot $DN $O/tmp.png | grep -o "App: *[0-9]*")
    vals="$vals [$f]"
    sleep 1
  done
  [ -n "$hold" ] && xdotool keyup $hold
  echo "$tag:$vals" >> $O/fps_log.txt
}
sample_fps "field_60" 5
sample_fps "field_holdL" 5 q
sleep 1; $S shot $DN $O/field_afterL.png >/dev/null
sample_fps "field_afterL" 5
$S key $DN n 250; sleep 3
$S shot $DN $O/menu.png >/dev/null
./tap.sh $DN 755 590 3
$S shot $DN $O/st1.png >/dev/null
$S key $DN w 200; sleep 2
$S shot $DN $O/st2.png >/dev/null
$S key $DN w 200; sleep 2
$S shot $DN $O/st3.png >/dev/null
rm -f $O/tmp.png
$S stop $DN >/dev/null
echo "DONE $L"
cat $O/fps_log.txt
