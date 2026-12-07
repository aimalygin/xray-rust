- The performance gate's contract can take one row off the 0.9.0 reference
  (`rowOverrides`, `"anchor": "prev"`), and does so for UDP over XHTTP on
  HTTP/2: the 0.9.0 build hangs there in about half of its runs, which ended
  the first campaign. The row is judged against 0.11.0 alone. The collector
  no longer ends a campaign over a compiler seen beside a run, which ended
  the second one (macOS's `ANECompilerService`): such a run is discarded,
  kept in the manifest, and repeated once no compiler has been seen for 20 s,
  at most 3 attempts per run and 30 discarded per campaign; a machine that
  stays busy for 15 minutes, or any other fault, still ends the campaign.
