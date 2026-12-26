- XHTTP over HTTP/2 on mobile profiles: downloads that an application stops
  reading, such as paused videos, no longer freeze all other XHTTP traffic
  for up to five seconds, and are no longer reset for it. This regression came
  with the shared read limit in 0.12.0: each fast download's window grew to
  4 MiB, so two paused ones filled the 8 MiB limit. Windows now grow only into
  the room that all downloads leave under the limit. Stalled downloads are
  reset only when they leave the others less than an eighth of it, those that
  stopped first going first, or when reads have been paused for five seconds.
  A few parallel downloads on a fast, distant path get smaller windows than
  in 0.12.0: about 2 MiB each for three.
