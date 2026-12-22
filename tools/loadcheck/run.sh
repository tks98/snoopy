#!/bin/bash
# Loads snoopy's BPF programs under each kernel fetch.sh has downloaded, and
# each vimto has (`make integration-vm KERNEL=...`), booting each in QEMU with
# loadcheck as init. Catches what the verifier of an older kernel
# rejects, and works where vimto doesn't (its 5.10 runs fail on an overlayfs
# xattr). Needs qemu-system for this machine's architecture, and cpio.
set -euo pipefail

cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -o "$tmp/init" ./tools/loadcheck
(cd "$tmp" && echo init | cpio -o -H newc 2>/dev/null | gzip > initrd.gz)

case $(uname -m) in
x86_64) qemu=(qemu-system-x86_64 -machine q35 -cpu max) console=ttyS0 ;;
aarch64) qemu=(qemu-system-aarch64 -machine virt -cpu max) console=ttyAMA0 ;;
*) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
[ -e /dev/kvm ] && qemu+=(-enable-kvm)

failed=0
shopt -s nullglob
kernels=("${KERNEL_DIR:-$HOME/.cache/snoopy-kernels}"/*/vmlinuz "$HOME"/.cache/vimto/*/contents/boot/vmlinuz)
if [ ${#kernels[@]} -eq 0 ]; then
	echo "no kernels; download some with tools/loadcheck/fetch.sh 5.10 6.1 ..." >&2
	exit 1
fi
for kernel in "${kernels[@]}"; do
	# QEMU reads stdin with -nographic, so it gets /dev/null.
	if ! timeout 600 "${qemu[@]}" -m 1G -smp 1 -nographic -no-reboot -kernel "$kernel" \
		-initrd "$tmp/initrd.gz" -append "console=$console panic=-1 quiet" < /dev/null > "$tmp/log" 2>&1; then
		echo "$kernel: QEMU failed or timed out" >&2
		failed=1
	fi
	# The serial console uses CRLF. A banner or even both sets of
	# results can precede a crash, so require the final acknowledgement.
	tr -d '\r' < "$tmp/log" > "$tmp/console"
	grep -a LOADCHECK "$tmp/console" | cut -c1-300 || true
	for result in "kernel: 5 passed" "pidns: 5 passed" "complete"; do
		if ! grep -aFxq "LOADCHECK $result" "$tmp/console"; then
			echo "$kernel: missing LOADCHECK $result" >&2
			failed=1
		fi
	done
	if grep -aq FAILED "$tmp/console"; then
		failed=1
	fi
done
exit $failed
