#!/bin/bash
# tap.sh <dn> <x> <y> [wait]
export DISPLAY=:$1; xdotool mousemove $2 $3; sleep 0.2; xdotool mousedown 1; sleep 0.25; xdotool mouseup 1; sleep ${4:-3}
