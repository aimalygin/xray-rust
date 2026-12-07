- The release evidence measures memory and CPU in a way that shows slow
  growth. Until 0.11 each release was compared with the one before it, by
  the sampled peak RSS and the speed of one flow, with a budget of 110% that
  only had to be disclosed; most of the memory growth since 0.9.0 was clean
  code pages, which RSS counts and the iOS footprint does not. From 0.12 one
  campaign runs the candidate, a copy of it, builds of 0.9.0 and 0.11.0, and
  the Xray-core v26.11.9 client, and each figure is judged against the
  better of 0.9.0 and the previous release, so no release can drift more
  than one threshold from 0.9.0. It records instructions per GiB, speed and
  peak footprint for every protocol the release comparison covered, plus
  VLESS over WebSocket and gRPC; the idle footprint of a typical client;
  the footprint per idle flow with 1000 flows open; and the peak and the
  memory still held after bursts on freedom, XHTTP packet-up with its real
  1,000,000-byte POST limit, Hysteria2 and WireGuard, also with the mobile
  memory class. Every protocol is compared with the Xray-core client in
  every release. A threshold applies only once an A/A campaign, the
  candidate against its own copy, has measured the noise of its figure; a
  row that fails is cleared by a new campaign in which it passes or by a
  bounded exception for that release (`docs/v012-release-evidence.md`).
