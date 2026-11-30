#!/bin/bash -e
compile_commands=$1
input=$2
output=$3
dep=$4
flags=$(python3 - <<END
import json
with open('$compile_commands') as f:
    commands = json.load(f)
for command in commands:
    if command['file'].endswith('asbestos/asbestos.c'):
        break
command = command['command'].split()
# The offsets header describes ONE cpu_state layout, so it must be compiled
# for a single architecture. Xcode passes every arch in ARCHS (e.g. the
# simulator slice is 'x86_64 arm64'); a universal compile cannot emit one
# header and fails with 'cannot use assembler output with multiple -arch
# options', leaving the header empty. Keep only the LAST -arch, which is
# the native arm64 of the host (the engine's real target), and drop the
# per-file output flags by anchoring on -MD rather than a token count.
arch_idx = [i for i, tok in enumerate(command) if tok == '-arch']
if arch_idx:
    keep = command[arch_idx[-1] + 1]
    for i in reversed(arch_idx):
        del command[i:i + 2]
    command += ['-arch', keep]
idx = command.index('-MD')
command = command[:idx] + ['-MD', '-MQ', '$output', '-MF', '$dep']
print(' '.join(command))
END
)
$flags $input -include "$(dirname $0)/staticdefine.h" -S -o - | \
sed -ne 's:^[[:space:]]*\.ascii[[:space:]]*"\(.*\)".*:\1:;
         /^->/{s:->#\(.*\):/* \1 */:;
         s:^->\([^ ]*\) [\$$#]*\([^ ]*\) \(.*\):#define \1 \2 /* \3 */:;
         s:->::; p;}' > $output
# sed magic was copied from the linux kernel build system
