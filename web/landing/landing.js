// The home page's one bit of behaviour: put the download for this device first and
// name it on the top Download button. The page works the same without it.
import './landing.css';

const PLATFORMS = [
  ['android', /Android/i, 'Android'],
  ['windows', /Windows/i, 'Windows'],
  ['mac', /Mac OS X|Macintosh/i, 'Mac'],
  ['linux', /Linux|X11/i, 'Linux'],
];

/** Which download suits this browser's device: 'windows', 'mac', 'linux', 'android' or null. */
export function platformOf(userAgent, touchPoints = 0) {
  if (/iPhone|iPad|iPod/i.test(userAgent)) return null;
  // iPads ask for desktop sites and say they're a Mac; a Mac has no touch screen.
  if (/Macintosh/i.test(userAgent) && touchPoints > 1) return null;
  const found = PLATFORMS.find(([, pattern]) => pattern.test(userAgent));
  return found ? found[0] : null;
}

function showMine() {
  const os = platformOf(navigator.userAgent, navigator.maxTouchPoints);
  const card = os && document.querySelector(`.dl[data-os="${os}"]`);
  if (!card) return;
  card.classList.add('mine');
  card.parentElement.prepend(card);
  const primary = card.querySelector('.btn-primary');
  const hero = document.getElementById('hero-download');
  if (primary && hero) {
    hero.href = primary.href;
    hero.textContent = `Download for ${PLATFORMS.find(([id]) => id === os)[2]}`;
  }
}

if (typeof document !== 'undefined') showMine();
