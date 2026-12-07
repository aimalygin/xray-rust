- The performance gate has its first thresholds, from the first complete A/A
  campaign (143 rows on main): instructions per GiB, footprint per held flow,
  the idle footprint and the heap held after a burst now fail a release
  campaign when the candidate is worse than its reference by more than 2 to
  3 % (or twice the campaign's own A/A), and each burst row has an absolute
  ceiling about 10 % above its measured level. Throughput, latency and peak
  footprint stay recorded only: their A/A on the release Mac while in use
  was 6 to 19 %.
