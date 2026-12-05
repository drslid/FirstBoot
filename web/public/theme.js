// Runs before the first paint so a chosen theme never flashes. Night is the default, Day follows the system.
try {
  var t = localStorage.getItem('fb-theme');
  if (t === 'night' || t === 'day') document.documentElement.setAttribute('data-theme', t);
} catch (e) {}
