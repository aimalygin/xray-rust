- WireGuard devices and MASQUE tunnels carry 256 TCP flows at once on the phone
  profiles, up from 64, and on the desktop ones, up from 128. One flow on a
  phone may use 1 MiB each way instead of 256 KiB, so a single download over a
  40 ms path reached 104 Mbit/s instead of 34. The busy flows of a stack still
  share 1 MiB of credit, with 64 KiB for each at least when receiving, so 256
  that receive at once may hold 16 MiB where 64 held 4, and as much again on
  the way to applications that read slowly. A flow used to keep the memory of
  its receive buffer until it closed; it now gives it back after five to ten
  seconds without data.
