#!/bin/bash
# rel.sh <label> <ips> <home> <dn> : release build: no counter at boot (title), L+SELECT x3 at title toggles on/off/on, App FPS
set -u; cd ~/projects/bis/tmp/eur; L=$1; S=./sess.sh; O=out/$L
$S start $L $2 $3 $4 >/dev/null 2>&1; sleep 60
export DISPLAY=:$4; W=$($S win $4); xdotool windowfocus $W
$S shot $4 $O/boot.png > $O/boot_ocr.txt; convert $O/boot.png -crop 40x28+808+251 +repage -scale 400% $O/boot_ctr.png
for k in 1 2 3; do xdotool keydown q; sleep 0.15; xdotool keydown n; sleep 0.25; xdotool keyup n; sleep 0.1; xdotool keyup q; sleep 1.5; $S shot $4 $O/tog$k.png >> $O/tog_ocr.txt; convert $O/tog$k.png -crop 40x28+808+251 +repage -scale 400% $O/tog${k}_ctr.png; done
convert $O/boot_ctr.png $O/tog1_ctr.png $O/tog2_ctr.png $O/tog3_ctr.png +append $O/ctr_strip.png
$S stop $4 >/dev/null; cat $O/boot_ocr.txt $O/tog_ocr.txt
