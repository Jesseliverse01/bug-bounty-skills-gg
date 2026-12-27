// Lab fixture: obfuscator-style string array + decoder + concat.
// None of the recovered endpoints appears in full in this file.
var _0xarr = ['/api/v2/ad', 'min/exp', 'ort', 'users', 'sessions',
               '/api/v2/', 'billing', 'refund'];
function _0xdec(i) { return _0xarr[i - 0x10]; }
var _0xalias = _0xdec;
const base = _0xdec(0x15);
async function load(userId) {
  await fetch(_0xdec(0x10) + _0xdec(0x11) + _0xdec(0x12));
  await fetch(`${base}${_0xdec(0x13)}/${userId}/${_0xdec(0x14)}`);
  await axios.post('/api/v2/internal/' + _0xalias(0x16) + '/' + _0xalias(0x17));
  await fetch(base + 'health');
}
//# sourceMappingURL=bundle.js.map
