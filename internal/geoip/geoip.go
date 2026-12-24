// Package geoip performs offline lookups in Core and the standalone community
// console. Managed enterprise Edge nodes do not bundle the reference files.
package geoip

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"
	"github.com/yaklang/yaklang/common/geo"
)

//go:embed data/*.gz data/sources.json
var assets embed.FS

type Source struct {
	IP           string  `json:"ip"`
	Country      string  `json:"country"`
	City         string  `json:"city"`
	Longitude    float64 `json:"longitude"`
	Latitude     float64 `json:"latitude"`
	ASN          uint    `json:"asn,omitempty"`
	Organization string  `json:"organization,omitempty"`
}

type Resolver struct {
	city *geo.Reader
	asn  *maxminddb.Reader
}

var once sync.Once
var bundled *Resolver
var bundleError error
var ready = make(chan struct{})
var ErrLoading = errors.New("FireBreak is preparing offline GeoIP resources")
var directoryMu sync.Mutex
var referenceDirectory string

// ConfigureDirectory is called by the host before constructing its HTTP handler.
func ConfigureDirectory(path string) {
	directoryMu.Lock()
	referenceDirectory = path
	directoryMu.Unlock()
}

func begin() { once.Do(func() { go func() { bundled, bundleError = load(); close(ready) }() }) }

func Bundled() (*Resolver, error) {
	begin()
	<-ready
	return bundled, bundleError
}

// Ready starts initialization without holding a dashboard request open.
func Ready() (*Resolver, error) {
	begin()
	select {
	case <-ready:
		return bundled, bundleError
	default:
		return nil, ErrLoading
	}
}

func load() (*Resolver, error) {
	manifest, err := assets.ReadFile("data/sources.json")
	if err != nil {
		return nil, err
	}
	var source struct {
		Files []struct {
			Name, SHA256 string
			Bytes        int64
		}
	}
	if err = json.Unmarshal(manifest, &source); err != nil {
		return nil, err
	}
	r := &Resolver{}
	directoryMu.Lock()
	directory := referenceDirectory
	directoryMu.Unlock()
	if directory == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		directory = filepath.Join(cache, "firebreak", "geoip")
	}
	if err = os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	for _, file := range source.Files {
		if file.Bytes <= 0 || file.Bytes > 140<<20 {
			return nil, fmt.Errorf("GeoIP resource size exceeds limit")
		}
		path := filepath.Join(directory, file.SHA256+".mmdb")
		if !verifiedFile(path, file.SHA256, file.Bytes) {
			if err = expand(file.Name, path, file.SHA256, file.Bytes); err != nil {
				return nil, err
			}
		}
		if strings.Contains(file.Name, "city") {
			r.city, err = geo.Open(path)
		} else {
			r.asn, err = maxminddb.Open(path)
		}
		if err != nil {
			return nil, err
		}
	}
	if r.city == nil || r.asn == nil {
		return nil, fmt.Errorf("incomplete GeoIP reference data")
	}
	return r, nil
}

func verifiedFile(path, expected string, size int64) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	return err == nil && n == size && hex.EncodeToString(h.Sum(nil)) == expected
}
func expand(name, path, expected string, size int64) error {
	compressed, err := assets.Open("data/" + name)
	if err != nil {
		return err
	}
	defer compressed.Close()
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	defer gz.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reference-*.next")
	if err != nil {
		return err
	}
	temporary := tmp.Name()
	defer os.Remove(temporary)
	defer tmp.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(gz, size+1))
	if err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != expected {
		return fmt.Errorf("GeoIP resource integrity failed: %s", name)
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func (r *Resolver) Lookup(address string) (Source, bool) {
	ip := net.ParseIP(address)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return Source{}, false
	}
	city, err := r.city.City(ip)
	if err != nil || city.Country.IsoCode == "" {
		return Source{}, false
	}
	lat, lon := city.Location.Latitude, city.Location.Longitude
	if math.IsNaN(lat) || math.IsNaN(lon) || math.Abs(lat) > 90 || math.Abs(lon) > 180 {
		return Source{}, false
	}
	s := Source{IP: ip.String(), Country: city.Country.IsoCode, City: city.City.Names["zh-CN"], Latitude: lat, Longitude: lon}
	if s.City == "" {
		s.City = city.City.Names["en"]
	}
	var asn struct {
		Number       uint   `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
	}
	if r.asn.Lookup(ip, &asn) == nil {
		s.ASN, s.Organization = asn.Number, asn.Organization
	}
	return s, true
}
