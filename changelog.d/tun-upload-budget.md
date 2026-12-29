- TUN uploads share a memory budget on the phone profiles, as downloads
  already do: 2 MiB on `Mobile`, 4 MiB on `MobilePlus`, 1 MiB on `LowMemory`.
  Each flow could queue 256 KiB towards its outbound whatever the others
  held, and 60 uploads at once took the process past the 50 MB or so that iOS
  allows a packet tunnel. Up to 8 uploading flows keep their whole queue on
  `Mobile`, and none gets less than 32 KiB.
