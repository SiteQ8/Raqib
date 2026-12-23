# Logging helpers for Raqib. Colour when the terminal supports it, plain otherwise.
# Read-only note: this file prints, it never changes anything.

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'; C_YEL=$'\033[33m'; C_CYAN=$'\033[36m'; C_GREEN=$'\033[32m'; C_MAG=$'\033[35m'
else
  C_RESET=; C_DIM=; C_BOLD=; C_RED=; C_YEL=; C_CYAN=; C_GREEN=; C_MAG=
fi

# the last step of everything printed for a person. where the terminal ends, a line is broken between
# two words and goes on under its own text, or at the last wide gap when all that follows it fits below.
# colour codes take no room. a file or a pipe gets every line whole.
wrap() {
  if [ ! -t 1 ]; then cat; return; fi
  local cols="${COLUMNS:-}"
  { [ -n "$cols" ] || cols="$(stty size <&3 2>/dev/null | cut -d' ' -f2)"; } 3>&1
  [ "${cols:-0}" -gt 0 ] || cols=80
  awk -v cols="$cols" '
    function plain(s) { gsub(/\033\[[0-9;]*m/, "", s); return s }
    {
      p = plain($0)
      if (!match(p, /^ *([-+]|[0-9]+|\[[a-z]+\]) +/)) match(p, /^ */)
      pad = sprintf("%" RLENGTH "s", "")
      while (length(plain($0)) > cols) {
        cut = gap = shown = 0
        for (i = 1; i <= length($0) && shown <= cols; i++) {
          c = substr($0, i, 1)
          if (c == "\033") { while (substr($0, i, 1) != "m") i++; continue }
          if (c == " " && shown > length(pad)) { cut = i; if (substr($0, i + 1, 1) == " ") gap = i }
          shown++
        }
        if (!cut) break
        rest = substr($0, gap + 1); sub(/^ +/, "", rest)
        if (gap && length(pad plain(rest)) <= cols) cut = gap
        rest = substr($0, cut + 1); sub(/^ +/, "", rest)
        line = substr($0, 1, cut - 1); sub(/ +$/, "", line)
        print line
        $0 = pad rest
      }
      print
    }'
}

log_info()  { printf '%s\n' "${C_DIM}$*${C_RESET}" >&2; }
log_step()  { printf '%s\n' "${C_CYAN}$*${C_RESET}" >&2; }
log_warn()  { printf '%s\n' "${C_YEL}$*${C_RESET}" >&2; }
log_error() { printf '%s\n' "${C_RED}$*${C_RESET}" >&2; }
log_ok()    { printf '%s\n' "${C_GREEN}$*${C_RESET}" >&2; }
