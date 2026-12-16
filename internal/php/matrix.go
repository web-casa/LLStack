package php

// RuntimeSpec defines a supported REMI/LiteHTTPD PHP branch in the EL9/EL10 matrix.
type RuntimeSpec struct {
	Version         string `json:"version"`
	RemiPackage     string `json:"remi_package"`
	RemiBinary      string `json:"remi_binary"`
	Recommended     bool   `json:"recommended"`
	EOL             bool   `json:"eol"`
	HiddenByDefault bool   `json:"hidden_by_default"`
	SupportNote     string `json:"support_note"`
}

// Matrix lists all supported PHP branches (8.0–8.6) with 8.5 as default recommended
// and EOL branches (8.0–8.2) clearly flagged and hidden by default.
var Matrix = []RuntimeSpec{
	{Version: "8.6", RemiPackage: "php86-php-litespeed", RemiBinary: "/opt/remi/php86/root/usr/bin/lsphp", SupportNote: "Current preview/bleeding branch"},
	{Version: "8.5", RemiPackage: "php85-php-litespeed", RemiBinary: "/opt/remi/php85/root/usr/bin/lsphp", Recommended: true, SupportNote: "Default recommended production branch"},
	{Version: "8.4", RemiPackage: "php84-php-litespeed", RemiBinary: "/opt/remi/php84/root/usr/bin/lsphp", SupportNote: "Active supported branch"},
	{Version: "8.3", RemiPackage: "php83-php-litespeed", RemiBinary: "/opt/remi/php83/root/usr/bin/lsphp", SupportNote: "Security-supported branch"},
	{Version: "8.2", RemiPackage: "php82-php-litespeed", RemiBinary: "/opt/remi/php82/root/usr/bin/lsphp", EOL: true, HiddenByDefault: true, SupportNote: "EOL — legacy compatibility only"},
	{Version: "8.1", RemiPackage: "php81-php-litespeed", RemiBinary: "/opt/remi/php81/root/usr/bin/lsphp", EOL: true, HiddenByDefault: true, SupportNote: "EOL — legacy compatibility only"},
	{Version: "8.0", RemiPackage: "php80-php-litespeed", RemiBinary: "/opt/remi/php80/root/usr/bin/lsphp", EOL: true, HiddenByDefault: true, SupportNote: "EOL — legacy compatibility only"},
}

// DefaultRecommendedVersion is the panel's default PHP version for new sites.
const DefaultRecommendedVersion = "8.5"

// SpecFor returns the RuntimeSpec for a PHP version string (e.g. "8.5").
func SpecFor(version string) (RuntimeSpec, bool) {
	for _, s := range Matrix {
		if s.Version == version {
			return s, true
		}
	}
	return RuntimeSpec{}, false
}
