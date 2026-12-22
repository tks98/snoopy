#!/bin/bash
# Feed run.sh synthetic serial logs and exit codes. Even if timeout is
# removed from the runner, only our stub QEMU is on its search path first.
set -euo pipefail
runner=$(dirname "$0")/run.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp" KERNEL_DIR="$tmp/kernels" PATH="$tmp:$PATH"
mkdir -p "$KERNEL_DIR/5.10"
touch "$KERNEL_DIR/5.10/vmlinuz"
printf '#!/bin/bash\nexit 0\n' > "$tmp/go"
printf '#!/bin/bash\ncat\n' > "$tmp/cpio"
printf '#!/bin/bash\necho x86_64\n' > "$tmp/uname"
printf '#!/bin/bash\nshift\nexec "$@"\n' > "$tmp/timeout"
cat > "$tmp/qemu-system-x86_64" <<'STUB'
#!/bin/bash
case "$*" in
*5.10/vmlinuz*) printf '%b' "$LOG"; exit "$STATUS" ;;
*) printf '%b' "$COMPLETE" ;;
esac
STUB
chmod +x "$tmp"/{go,cpio,uname,timeout,qemu-system-x86_64}

check() {
	local status=pass
	LOG=$2 STATUS=$3 "$runner" > "$tmp/log" 2>&1 || status=fail
	if [[ $status != "$1" ]]; then
		echo "unexpected $status for serial log $2 and exit $3" >&2
		exit 1
	fi
}

banner='LOADCHECK kernel 5.10\r\n'
kernel='LOADCHECK kernel: 5 passed\r\n'
pidns='LOADCHECK pidns: 5 passed\r\n'
doneLine='LOADCHECK complete\r\n'
export COMPLETE="$banner$kernel$pidns$doneLine"
check pass "$COMPLETE" 0
check fail "$banner" 124
check fail "$COMPLETE" 1
check fail "$banner$kernel$pidns" 0
check fail "$kernel$doneLine" 0
check fail "$pidns$doneLine" 0
check fail "${kernel}LOADCHECK pidns: 4 passed\r\n$doneLine" 0
check fail "${COMPLETE}LOADCHECK pidns: FAILED: child exited" 0
# Success on a later kernel must not erase the first failure.
mkdir -p "$KERNEL_DIR/6.12"
touch "$KERNEL_DIR/6.12/vmlinuz"
check fail "$banner" 0
