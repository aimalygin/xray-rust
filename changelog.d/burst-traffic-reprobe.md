- `burstObservatory` now records real-traffic open failures as failed samples
  of the outbound's burst window and wakes the observer to re-probe that
  outbound after the 10-second failure cooldown instead of waiting for its
  random scheduled ping. The re-probe result is another burst sample; real
  reports carry the generic `Transport` failure category.
