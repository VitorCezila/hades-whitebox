/*
 * gate.js — the 5.9 Frida GATE hook (docs/harden.md §11 row 5.9). Harness, not the attack: the
 * gate proves the instrumentation path works (the hook fires and reads its target) so that a
 * "garbage" result on the shipped library means something (decision 6). The attacker's own hooks,
 * written from the stripped library only, live next to this file and are reported in
 * docs/attack-report.md.
 *
 * gate.py prepends:  const OFFSET = <int>;  const READY = "<path>";
 * OFFSET is the masked-core key load's address in libhades.so, resolved by the harness from the
 * plugin's unstripped copy of the same build (same layout as the stripped, sealed library).
 * Signature at the target: (ctx, dom, e, rho, key_len); e is the key's resting form under the
 * domain, which the hook reads (its length is reported, never its bytes).
 */
'use strict';

let hits = 0;
let reads = 0;

const mod = Process.getModuleByName('libhades.so');
const target = mod.base.add(OFFSET);

Interceptor.attach(target, {
    onEnter(args) {
        hits++;
        const keyLen = args[4].toInt32();
        if (keyLen === 16 || keyLen === 32) {
            const bytes = args[2].readByteArray(keyLen);
            if (bytes !== null && bytes.byteLength === keyLen) reads++;
        }
        send({ type: 'hit', hits: hits, reads: reads });
    }
});

// Signal the probe test from inside its own process (app uid, app file label).
const f = new File(READY, 'w');
f.write('hooked\n');
f.close();
send({ type: 'armed', offset: OFFSET, target: target.toString(), module_size: mod.size });
