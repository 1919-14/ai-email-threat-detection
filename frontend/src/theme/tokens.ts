/**
 * Hand-drawn design tokens. See design/design.md.
 * Never use plain rounded-* classes for containers/buttons/inputs; use these wobbly radii.
 */
export const wobbly = '255px 15px 225px 15px / 15px 225px 15px 255px';
export const wobblyMd = '15px 255px 15px 225px / 225px 15px 255px 15px';
export const wobblySm = '125px 10px 115px 10px / 10px 115px 10px 125px';

export const colors = {
  paper: '#fdfbf7',
  pencil: '#2d2d2d',
  muted: '#e5e0d8',
  marker: '#ff4d4d',
  ballpoint: '#2d5da1',
  postit: '#fff9c4',
  white: '#ffffff',
} as const;

export const shadows = {
  standard: '4px 4px 0px 0px #2d2d2d',
  emphasized: '8px 8px 0px 0px #2d2d2d',
  hover: '2px 2px 0px 0px #2d2d2d',
  card: '3px 3px 0px 0px rgba(45, 45, 45, 0.1)',
} as const;
