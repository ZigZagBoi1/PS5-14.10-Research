// Loads the public Relapse WebKit stage (7.00-13.60) in the guide browser.
// The page beacons RELAPSE-* markers to the server so one log shows how far it got.
// See findings/RELAPSE_14_10.md for the harness, including the MIME and stub traps.
location.replace('/corpus/relapse.html?v=3');
