// Node module-resolution hook: `react-native` resolves to the fake for the
// duration of the test process. Registered by register.mjs.
const FAKE = new URL('./fake-react-native.mjs', import.meta.url).href;

export async function resolve(specifier, context, next) {
  if (specifier === 'react-native') {
    return { url: FAKE, shortCircuit: true };
  }
  return next(specifier, context);
}
