import { useEffect, useRef, useState } from 'react';
import type { Map as LeafletMap } from 'leaflet';
import 'leaflet/dist/leaflet.css';
import { wobblySm } from '../theme/tokens';

interface SenderMapProps {
  latitude: number;
  longitude: number;
  placeLabel: string;
}

/**
 * Leaflet map of the sending server's estimated location with an always-visible
 * text fallback when map tiles or the library are unavailable offline.
 */
export function SenderMap({ latitude, longitude, placeLabel }: SenderMapProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [mapReady, setMapReady] = useState(false);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let map: LeafletMap | null = null;

    async function initialise() {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        setUnavailable(true);
        return;
      }
      try {
        const leafletModule = await import('leaflet');
        const L = leafletModule.default;
        if (cancelled || !containerRef.current) {
          return;
        }
        map = L.map(containerRef.current, {
          scrollWheelZoom: false,
          attributionControl: false,
          zoomControl: false,
        }).setView([latitude, longitude], 4);
        const tiles = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
          maxZoom: 12,
        });
        tiles.on('tileerror', () => {
          if (!cancelled) {
            setUnavailable(true);
          }
        });
        tiles.addTo(map);
        const marker = L.divIcon({
          className: 'aetd-map-marker',
          html: '<span></span>',
          iconSize: [20, 20],
          iconAnchor: [10, 10],
        });
        L.marker([latitude, longitude], { icon: marker })
          .bindTooltip('Sending server location (estimated)')
          .addTo(map);
        if (!cancelled) {
          setMapReady(true);
        }
      } catch {
        if (!cancelled) {
          setUnavailable(true);
        }
      }
    }

    void initialise();
    return () => {
      cancelled = true;
      map?.remove();
    };
  }, [latitude, longitude]);

  return (
    <div className="mt-3" data-testid="sender-map-region">
      <p className="font-body text-sm text-pencil/65">
        Sending server location &mdash; estimated from headers and can be forged. Not the
        sender&apos;s personal location.
      </p>
      <div
        data-testid="sender-map"
        role="img"
        aria-label={`Map of sending server location near ${placeLabel} (${latitude.toFixed(4)}, ${longitude.toFixed(4)})`}
        className="mt-2 h-48 w-full overflow-hidden border-2 border-dashed border-pencil/50 bg-muted/60"
        style={{ borderRadius: wobblySm }}
      >
        <div ref={containerRef} className="h-full w-full" />
      </div>
      <p className="mt-1 font-body text-sm text-pencil/70" data-testid="sender-map-caption">
        Coordinates: {latitude.toFixed(4)}, {longitude.toFixed(4)}
        {placeLabel ? ` (${placeLabel})` : ''} &middot; Map tiles &copy; OpenStreetMap contributors
      </p>
      {unavailable && (
        <p
          data-testid="sender-map-offline"
          role="status"
          className="mt-1 border-2 border-dashed border-ballpoint bg-paper px-2 py-1 font-body text-sm text-ballpoint"
          style={{ borderRadius: wobblySm }}
        >
          Map tiles are unavailable offline &mdash; use the coordinates and location text above.
        </p>
      )}
      {!unavailable && !mapReady && (
        <p className="mt-1 font-body text-sm text-pencil/60" role="status">
          Drawing the map...
        </p>
      )}
    </div>
  );
}
