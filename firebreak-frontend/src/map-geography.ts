import { locale, perLocale } from "@/i18n";
import {
  geoArea,
  geoCentroid,
  geoGraticule10,
  geoMercator,
  geoNaturalEarth1,
  geoPath,
} from "d3-geo";
import type { Feature, FeatureCollection, MultiPolygon } from "geojson";
import stored from "./assets/geography/countries.json";
import china from "./assets/geography/china-preview.json";
import {
  chinaRegions,
  expandTrafficRegions,
  sourceRegionName,
  trafficRegionName,
} from "./traffic-regions";

export type CountryProperties = { code: string; name: string; nameEn: string };
export type CountryFeature = Feature<MultiPolygon, CountryProperties>;
function decodeRing(value: string, precision = 10000): number[][] {
  const points: number[][] = [];
  let index = 0,
    longitude = 0,
    latitude = 0;
  function coordinate() {
    let result = 0,
      shift = 0,
      byte: number;
    do {
      byte = value.charCodeAt(index++) - 63;
      result |= (byte & 31) << shift;
      shift += 5;
    } while (byte >= 32);
    return result & 1 ? ~(result >> 1) : result >> 1;
  }
  while (index < value.length) {
    longitude += coordinate();
    latitude += coordinate();
    points.push([longitude / precision, latitude / precision]);
  }
  return points;
}
const decodedCountries: CountryFeature[] = [
  ...stored.countries.filter((country) => !chinaRegions.includes(country.code)),
  ...china.regions,
].map((country) => ({
  type: "Feature",
  id: country.code,
  properties: {
    code: country.code,
    get name() {
      if (country.code.length === 2) return sourceRegionName(country.code);
      return locale() === "en" ? country.nameEn : country.name;
    },
    nameEn: country.nameEn,
  },
  geometry: {
    type: "MultiPolygon",
    coordinates: country.polygons.map((polygon) => {
      const rings = polygon.map((ring) =>
        decodeRing(ring, chinaRegions.includes(country.code) ? 100000 : 10000),
      );
      // D3 treats reversed exteriors (including a small island in KI) as
      // the complement of the polygon. No land polygon covers a hemisphere.
      if (geoArea({ type: "Polygon", coordinates: [rings[0]] }) > 2 * Math.PI)
        for (const ring of rings) ring.reverse();
      return rings;
    }),
  },
}));
// Natural Earth can split one ISO region across multiple records (for example AU).
// Preserve every polygon while presenting one selectable country/region.
const countriesByCode = new Map<string, CountryFeature>();
for (const feature of decodedCountries) {
  const existing = countriesByCode.get(feature.properties.code);
  if (existing)
    existing.geometry.coordinates.push(...feature.geometry.coordinates);
  else countriesByCode.set(feature.properties.code, feature);
}
export const countries = [...countriesByCode.values()];
export const countryOptions = perLocale(() => [
  ...["CN", "CN-MAINLAND", "CN-HMT"].map((id) => ({
    id,
    name: trafficRegionName(id),
    china: true,
  })),
  ...countries
    .filter(
      (country) =>
        country.id !== "AQ" && !chinaRegions.includes(country.properties.code),
    )
    .map((country) => ({
      id: country.properties.code,
      name: country.properties.name,
      china: false,
    }))
    .sort((a, b) => a.name.localeCompare(b.name, locale())),
]);
export const countryName = (code: string) =>
  countries.find((country) => country.id === code)?.properties.name || code;
const world: FeatureCollection<MultiPolygon, CountryProperties> = {
  type: "FeatureCollection",
  features: countries.filter((country) => country.id !== "AQ"),
};

export function geographyProjection(
  country: string | readonly string[],
  mapWidth = 760,
  height = 420,
) {
  const selectedCodes = new Set(expandTrafficRegions(country));
  const features = countries.filter((feature) =>
    selectedCodes.has(feature.properties.code),
  );
  const selected:
    | FeatureCollection<MultiPolygon, CountryProperties>
    | undefined = features.length
    ? { type: "FeatureCollection", features }
    : undefined;
  const projection = selected
    ? geoMercator()
        .rotate([-geoCentroid(selected)[0], 0])
        .fitExtent(
          [
            [25, 38],
            [mapWidth - 25, height - 25],
          ],
          selected,
        )
    : geoNaturalEarth1().fitExtent(
        [
          [14, 34],
          [mapWidth - 14, height - 20],
        ],
        world,
      );
  projection.clipExtent([
    [0, 0],
    [mapWidth, height],
  ]);
  const path = geoPath(projection).digits(2);
  return {
    project: (coordinates: [number, number]) => projection(coordinates),
    paths: countries
      .filter((feature) => feature.id !== "AQ")
      .map((feature) => ({ ...feature.properties, path: path(feature) || "" })),
    grid: path(geoGraticule10()) || "",
    maritime:
      path({
        type: "MultiPolygon",
        coordinates: china.maritime.map((polygon) =>
          polygon.map((ring) => decodeRing(ring, 100000)),
        ),
      }) || "",
  };
}
