package application

import (
	"strings"
	"testing"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

func TestValidateRegistration(t *testing.T) {
	strongSecret := strings.Repeat("s", 48)
	tests := []struct {
		name         string
		registration domain.Registration
		wantError    bool
	}{
		{
			name: "android fcm",
			registration: domain.Registration{
				InstallationID:       "installation",
				DeviceSecret:         strongSecret,
				Provider:             "fcm",
				FirebaseInstallation: "fid",
				Platform:             "android",
			},
		},
		{
			name: "android unifiedpush",
			registration: domain.Registration{
				InstallationID: "installation",
				DeviceSecret:   strongSecret,
				Provider:       "unifiedpush",
				Endpoint:       "https://push.example/endpoint",
				P256DH:         "public-key",
				Auth:           "auth-secret",
				Platform:       "android",
			},
		},
		{
			name: "ios apns",
			registration: domain.Registration{
				InstallationID:  "installation",
				DeviceSecret:    strongSecret,
				Provider:        "apns",
				APNsDeviceToken: "0123456789abcdef",
				Platform:        "ios",
			},
		},
		{
			name: "weak device secret",
			registration: domain.Registration{
				InstallationID: "installation",
				DeviceSecret:   "short",
				Provider:       "embedded_socket",
				Platform:       "android",
			},
			wantError: true,
		},
		{
			name: "missing fcm fid",
			registration: domain.Registration{
				InstallationID: "installation",
				DeviceSecret:   strongSecret,
				Provider:       "fcm",
				Platform:       "android",
			},
			wantError: true,
		},
		{
			name: "missing apns token",
			registration: domain.Registration{
				InstallationID: "installation",
				DeviceSecret:   strongSecret,
				Provider:       "apns",
				Platform:       "ios",
			},
			wantError: true,
		},
		{
			name: "apns cannot claim android",
			registration: domain.Registration{
				InstallationID:  "installation",
				DeviceSecret:    strongSecret,
				Provider:        "apns",
				APNsDeviceToken: "token",
				Platform:        "android",
			},
			wantError: true,
		},
		{
			name: "fcm cannot claim ios",
			registration: domain.Registration{
				InstallationID:       "installation",
				DeviceSecret:         strongSecret,
				Provider:             "fcm",
				FirebaseInstallation: "fid",
				Platform:             "ios",
			},
			wantError: true,
		},
		{
			name: "unsupported platform",
			registration: domain.Registration{
				InstallationID: "installation",
				DeviceSecret:   strongSecret,
				Provider:       "embedded_socket",
				Platform:       "desktop",
			},
			wantError: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateRegistration(test.registration)
			if (err != nil) != test.wantError {
				t.Fatalf("validateRegistration() error = %v, wantError = %v", err, test.wantError)
			}
		})
	}
}

func TestNormalizeRegistrationDefaultsMissingPlatformToAndroid(t *testing.T) {
	registration := domain.Registration{}
	normalizeRegistration(&registration)
	if registration.Platform != "android" {
		t.Fatalf("Platform = %q, want android", registration.Platform)
	}
}

func TestNormalizeRegistrationCanonicalizesTransport(t *testing.T) {
	registration := domain.Registration{
		Platform:        " IOS ",
		Provider:        " APNS ",
		APNsDeviceToken: "  0123ABCD  ",
	}
	normalizeRegistration(&registration)
	if registration.Platform != "ios" {
		t.Fatalf("Platform = %q, want ios", registration.Platform)
	}
	if registration.Provider != "apns" {
		t.Fatalf("Provider = %q, want apns", registration.Provider)
	}
	if registration.APNsDeviceToken != "0123ABCD" {
		t.Fatalf("APNsDeviceToken = %q", registration.APNsDeviceToken)
	}
}
