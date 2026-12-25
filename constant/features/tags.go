package features

func Tags() (tags []string) {
	if CMFA {
		tags = append(tags, "cmfa")
	}
	if WithLowMemory {
		tags = append(tags, "with_low_memory")
	}
	if NoFakeTCP {
		tags = append(tags, "no_fake_tcp")
	}
	if NoNaive {
		tags = append(tags, "no_naive")
	}
	if NoTailscale {
		tags = append(tags, "no_tailscale")
	}
	if NoZeroTier {
		tags = append(tags, "no_zerotier")
	}
	if NoEasyTier {
		tags = append(tags, "no_easytier")
	}
	if NoTsubasa {
		tags = append(tags, "no_tsubasa")
	}
	if WithGVisor {
		tags = append(tags, "with_gvisor")
	}
	return
}
