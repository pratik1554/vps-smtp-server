# Self-scan milter mode.
#
# The shipped proxy worker already listens on localhost:11332 in milter mode.
# This override replaces the whole upstream section so that the proxy scans and
# signs messages itself instead of forwarding them to a scanner layer.
upstream "local" {
  self_scan = yes;
}
