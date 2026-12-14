// Links made before the home page existed open the web app at the site's address:
// room codes (#room=7-guitar-orbit, also in QR codes from the apps) and the app's pages
// (#encrypt, #keys and so on). This runs before the home page shows and sends them on.
(function () {
  var hash = location.hash;
  if (/^#(room=|(encrypt|decrypt|keys|rooms|about)$)/.test(hash)) location.replace('app/' + hash);
})();
