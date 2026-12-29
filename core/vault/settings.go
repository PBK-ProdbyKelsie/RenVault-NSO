package vault

import (
	"maps"
	"slices"
	"strconv"
	"time"
)

type Settings struct {
	SortField       string            `cbor:"sort_field,omitempty" json:"sortField"`
	SortAscending   bool              `cbor:"sort_ascending,omitempty" json:"sortAscending"`
	AutoLockMinutes int               `cbor:"auto_lock_minutes,omitempty" json:"autoLockMinutes"`
	Preferences     map[string]string `cbor:"preferences,omitempty" json:"preferences"`
}

var sharedPreferenceKeys = map[string]bool{
	"clipboard_clear_seconds": true, "update_channel": true, "update_auto": true,
	"autofill_inline": true, "autofill_copy_totp": true, "block_screenshots": true,
	"generator_kind": true, "generator_length": true, "generator_words": true,
	"generator_digits": true, "generator_symbols": true,
	"sort_field": true, "sort_ascending": true, "auto_lock_minutes": true,
	"name_notice":   true,
	"sync_settings": true,
}

func (v *Vault) SetAppPreference(key, value string) error {
	if !sharedPreferenceKeys[key] {
		return nil
	}
	v.mu.Lock()
	if v.p == nil {
		v.mu.Unlock()
		return errLocked
	}
	changed, err := v.setAppPreferenceLocked(key, value)
	if err != nil || !changed {
		v.mu.Unlock()
		return err
	}
	err = v.saveLocked()
	v.mu.Unlock()
	if err == nil {
		v.kick()
	}
	return err
}

func (v *Vault) setAppPreferenceLocked(key, value string) (bool, error) {
	if v.p.Settings.Preferences == nil {
		v.p.Settings.Preferences = map[string]string{}
	}
	localSame := v.p.Settings.Preferences[key] == value
	shareEnabled := v.sh != nil && (key == "sync_settings" || v.p.Settings.Preferences["sync_settings"] != "off")
	if localSame && !shareEnabled {
		return false, nil
	}
	if shareEnabled {
		if current, ok := v.sh.AppSettings[key]; ok {
			var sharedValue string
			if localSame && openBlob(v.sharedKeyLocked(), "app-setting:"+key, current, &sharedValue) && sharedValue == value {
				return false, nil
			}
		}
		sealed, err := v.sh.putBlob(v.sharedKeyLocked(), "app-setting:"+key, value)
		if err != nil {
			return false, err
		}
		if v.sh.AppSettings == nil {
			v.sh.AppSettings = map[string]sealedBlob{}
		}
		v.sh.AppSettings[key] = sealed
	}
	if localSame {
		return true, nil
	}
	v.p.Settings.Preferences[key] = value
	return true, nil
}

var sortFields = []string{"title", "website", "modified", "created"}

const AutoLockImmediate = -1

var autoLockChoices = []int{AutoLockImmediate, 1, 5, 15, 30, 60, 0}

func AutoLockChoices() []int {
	return slices.Clone(autoLockChoices)
}

func defaultSettings() Settings {
	return Settings{SortField: "title", SortAscending: true, AutoLockMinutes: 5}
}

func (s Settings) sanitized() Settings {
	d := defaultSettings()
	if s.SortField == "" && s.AutoLockMinutes == 0 && !s.SortAscending && len(s.Preferences) == 0 {
		return d
	}
	switch {
	case s.SortField == "":
		s.SortField = d.SortField
		s.SortAscending = d.SortAscending
	case !slices.Contains(sortFields, s.SortField):
		s.SortField = d.SortField
	}
	if !slices.Contains(autoLockChoices, s.AutoLockMinutes) {
		s.AutoLockMinutes = d.AutoLockMinutes
	}
	return s
}

func (s Settings) autoLock() time.Duration {
	return time.Duration(s.AutoLockMinutes) * time.Minute
}

func (v *Vault) Settings() Settings {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.p == nil {
		return defaultSettings()
	}
	settings := v.p.Settings.sanitized()
	settings.Preferences = maps.Clone(settings.Preferences)
	return settings
}

func (v *Vault) SetAutoLockMinutes(m int) error {
	v.mu.Lock()
	if v.p == nil {
		v.mu.Unlock()
		return errLocked
	}
	next := v.p.Settings.sanitized()
	next.AutoLockMinutes = m
	next = next.sanitized()
	v.autoLock = next.autoLock()
	v.resetTimerLocked()
	if v.p.Settings.SortField == next.SortField && v.p.Settings.SortAscending == next.SortAscending && v.p.Settings.AutoLockMinutes == next.AutoLockMinutes && maps.Equal(v.p.Settings.Preferences, next.Preferences) {
		v.mu.Unlock()
		return nil
	}
	v.p.Settings = next
	if v.sh != nil {
		if _, err := v.setAppPreferenceLocked("auto_lock_minutes", strconv.Itoa(next.AutoLockMinutes)); err != nil {
			v.mu.Unlock()
			return err
		}
	}
	err := v.saveLocked()
	v.mu.Unlock()
	if err == nil {
		v.kick()
	}
	return err
}

func (v *Vault) applyAutoLockLocked() {
	if v.p == nil {
		return
	}
	v.autoLock = v.p.Settings.sanitized().autoLock()
}

func (v *Vault) SetSort(field string, ascending bool) error {
	v.mu.Lock()
	if v.p == nil {
		v.mu.Unlock()
		return errLocked
	}
	v.resetTimerLocked()
	next := v.p.Settings.sanitized()
	next.SortField = field
	next.SortAscending = ascending
	next = next.sanitized()
	if v.p.Settings.SortField == next.SortField && v.p.Settings.SortAscending == next.SortAscending && v.p.Settings.AutoLockMinutes == next.AutoLockMinutes && maps.Equal(v.p.Settings.Preferences, next.Preferences) {
		v.mu.Unlock()
		return nil
	}
	v.p.Settings = next
	if v.sh != nil {
		if _, err := v.setAppPreferenceLocked("sort_field", next.SortField); err != nil {
			v.mu.Unlock()
			return err
		}
		if _, err := v.setAppPreferenceLocked("sort_ascending", strconv.FormatBool(next.SortAscending)); err != nil {
			v.mu.Unlock()
			return err
		}
	}
	err := v.saveLocked()
	v.mu.Unlock()
	if err == nil {
		v.kick()
	}
	return err
}
