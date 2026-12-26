- WireGuard devices and MASQUE tunnels carry 256 TCP flows at once on the
  phone profiles, up from 64, and on the desktop ones, up from 128. One flow
  on a phone may use 1 MiB each way instead of 256 KiB, so a single download
  over a 40 ms path reached 104 Mbit/s instead of 34. The busy flows of a
  stack still share 1 MiB of credit, with 64 KiB for each at least when
  receiving, so 256 of them may hold 16 MiB where 64 held 4.
