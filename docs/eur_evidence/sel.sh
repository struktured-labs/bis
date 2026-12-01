#!/bin/bash
# sel.sh <label> <ips|none> <home> <dn> <keys: sel|lsel> : load slot 1 field, press SELECT (or L+SELECT) once, screenshot
set -u; cd ~/projects/bis/tmp/eur; L=$1; S=./sess.sh; O=out/$L; DN=$4
SAVES=../ff/cp_saves $S start $L $2 $3 $4 >/dev/null 2>&1; sleep 60
K(){ $S key $DN $1 ${2:-250}; sleep ${3:-3}; }
K a 250 3.5; K a 250 3.5; K a 250 3.5; K t 200 0.8; K a 250 10; $S shot $4 $O/before.png >/dev/null
export DISPLAY=:$4; W=$($S win $4); xdotool windowfocus $W
if [ $5 = lsel ]; then xdotool keydown q; sleep 0.15; xdotool keydown n; sleep 0.25; xdotool keyup n; sleep 0.1; xdotool keyup q; else xdotool keydown n; sleep 0.25; xdotool keyup n; fi
sleep 2; $S shot $4 $O/after.png >/dev/null; $S stop $4 >/dev/null; echo done
