section: Fixed
* Bound every Linux `/sys` and `/proc` text read in `srx-sandbox-sys` with a `Read::take` cap. State and version files cap at `4 KiB`. The `/proc/net/route` and `/proc/net/ipv6_route` tables cap at `512 KiB`. An oversized pseudo-file no longer exhausts memory in a host capability probe.
* Bound the `/sys/class/rfkill` and `/sys/class/net` directory scans at `1,024` entries. A probe no longer stalls on an oversized sysfs directory. Well-formed hosts keep the same probe results.
