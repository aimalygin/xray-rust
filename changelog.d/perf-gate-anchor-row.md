- The performance gate's contract can take one row off the 0.9.0 reference
  (`rowOverrides`, `"anchor": "prev"`), and does so for UDP over XHTTP on
  HTTP/2: the 0.9.0 build hangs there in about half of its runs, which ended
  the first campaign. The row is judged against 0.11.0 alone.
