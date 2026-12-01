#!/bin/bash
# ser.sh <dn> <outdir> <tag> <n> [holdkeys...] : n samples (~0.6s apart) of Azahar App FPS (OCR) + counter crop; holds keys during
DN=$1; O=$2; T=$3; N=$4; shift 4; export DISPLAY=:$DN; W=$(./sess.sh win $DN); xdotool windowfocus $W
for k in "$@"; do xdotool keydown $k; done
for i in $(seq -w 1 $N); do xwd -root -silent | convert xwd:- $O/${T}_$i.png; a=$(convert $O/${T}_$i.png -crop 520x30+440+733 +repage -resize 300% - | tesseract - - 2>/dev/null | grep -o "App: *[0-9]*" ); echo "$i $(date +%s.%N | cut -c1-14) $a" >> $O/${T}.txt; sleep 0.4; done
for k in "$@"; do xdotool keyup $k; done
convert $O/${T}_01.png -crop 40x28+808+251 +repage -scale 400% $O/${T}_ctr01.png
cat $O/${T}.txt | awk "{print \$NF}" | sort | uniq -c | tr "\n" " "; echo
