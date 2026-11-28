// The BGS-CC security of the candidate of your own, off the page's thread: the
// local table of a new code takes from milliseconds to tens of seconds.
// stateless.js posts { key, g, q, table } and gets { key, g, bits, table }
// back; table is the local table of the code, sent along when the page has it.
'use strict';
importScripts('model.js');

onmessage = e => {
  const { key, g, q } = e.data;
  const table = e.data.table || bgsLocalTable(g.c, g.E);
  postMessage({ key, g, bits: bgsCoverBits(g, q, table), table });
};
