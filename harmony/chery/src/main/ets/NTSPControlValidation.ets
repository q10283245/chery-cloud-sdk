import { JsonObject, CheryError, str } from './Protocol';

/** Shared semantic checks after ControlCatalog prepares the native NTSP parameters. */
export class NTSPControlValidation {
  static validate(action: string, p: JsonObject): void {
    if (['vin', 'seq', 'clientType'].some((k: string) => p[k] !== undefined)) { throw new CheryError('invalidInput'); }
    if (['engine', 'window', 'tailgate'].includes(action) && !(action === 'window' && p['controlType'] === undefined) && (typeof p['controlType'] !== 'string' || !(action === 'window' ? ['0', '1', '2'] : ['0', '1']).includes(str(p['controlType'])))) { throw new CheryError('invalidInput'); }
    let timed = (action === 'engine' && p['controlType'] === '1') || (action === 'air' && p['airControlType'] === '1') || (action === 'front_windshield' && p['frontWindshieldHeat'] === '1') || (action === 'seat' && p['times'] !== undefined);
    if (timed) { let t = p['times']; if (action === 'air' ? typeof t !== 'string' || !/^[0-9]+$/.test(str(t)) || Number(t) <= 0 : typeof t !== 'number' || !Number.isInteger(t as number) || (t as number) <= 0) { throw new CheryError('invalidInput'); } }
    if (action === 'sunroof' && (typeof p['skylightType'] !== 'string' || typeof p['controlType'] !== 'string')) { throw new CheryError('invalidInput'); }
  }
}
