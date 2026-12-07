- The performance gate judges the UDP rows against 0.11.0 alone: the 0.9.0
  build hangs on UDP now and then (in about half of its runs over XHTTP on
  HTTP/2, in one of 26 elsewhere), which ended the first and the third
  campaign. The contract can also take a single row off the 0.9.0 reference
  (`rowOverrides`, `"anchor": "prev"`). The collector no longer ends a
  campaign over a compiler seen beside a run, which ended the second one
  (macOS's `ANECompilerService`): such a run is discarded, kept in the
  manifest, and repeated once no compiler has been seen for 20 s, at most 5
  attempts per run and 60 discarded per campaign; a machine that stays busy
  for 15 minutes, or any other fault, still ends the campaign.
