set pagination off
target remote 127.0.0.1:24851
printf "VER word@0x110000=%08x  word@0x31F108=%08x\n", *(unsigned*)0x110000, *(unsigned*)0x31F108
detach
