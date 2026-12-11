/**
 * The @cardananium/prover-react-native example: one screen
 * that runs the smoke of `src/smoke.ts` — `Prover.create` over the fixture
 * server on the Mac, the shielded transfer checked, estimated, proved at
 * the golden's seed (sha256 == goldens/tx.txt) and through the production
 * entry — and prints every line to the console and the screen, then POSTs
 * the JSON report to the collector `packages/scripts/ios-example.sh`
 * listens on. `tools/generate.mjs` writes `src/generated/` before a build.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, SafeAreaView, ScrollView, StatusBar, StyleSheet, Text, View } from 'react-native';
import { CONFIG } from './src/generated/config';
import { postReport, runSmoke } from './src/smoke';
import { runBench } from './src/bench';
import type { SmokeReport } from './src/smoke';

function App(): React.JSX.Element {
  const [lines, setLines] = useState<string[]>([]);
  const [state, setState] = useState<'idle' | 'running' | 'ok' | 'failed'>('idle');
  const running = useRef(false);

  const run = useCallback(async () => {
    if (running.current) {
      return;
    }
    running.current = true;
    setState('running');
    setLines([]);
    const log = (line: string): void => {
      console.log(line);
      setLines((prev) => [...prev, line]);
    };
    let report: SmokeReport | undefined;
    if ((CONFIG as unknown as { bench?: string }).bench) {
      // The comparison benchmark's phone arm (src/bench.ts), reported to the Mac as it goes.
      const ok = await runBench(log).catch(() => false);
      running.current = false;
      setState(ok ? 'ok' : 'failed');
      return;
    }
    try {
      report = await runSmoke(log);
      log(`PNP-REPORT ${JSON.stringify(report)}`);
      await postReport(report, log);
    } finally {
      running.current = false;
      setState(report?.ok ? 'ok' : 'failed');
    }
  }, []);

  useEffect(() => {
    if (CONFIG.autorun) {
      void run();
    }
  }, [run]);

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="dark-content" />
      <View style={styles.header}>
        <Text style={styles.title}>party-night prover</Text>
        <Text style={styles.sub}>
          {CONFIG.network} · {CONFIG.source || 'the bucket'} · {CONFIG.runs} production runs
        </Text>
        <Pressable onPress={run} disabled={state === 'running'} style={[styles.button, state === 'running' && styles.buttonBusy]} testID="run">
          <Text style={styles.buttonText}>{state === 'running' ? 'running…' : state === 'idle' ? 'Run the smoke' : `Run again (last: ${state})`}</Text>
        </Pressable>
      </View>
      <ScrollView style={styles.log} contentContainerStyle={styles.logContent}>
        {lines.map((l, i) => (
          <Text key={i} style={[styles.line, l.startsWith('PNP-ERROR') && styles.bad, l.startsWith('PNP-GOLDEN') && styles.good]} selectable>
            {l.startsWith('PNP-REPORT') ? 'PNP-REPORT (posted)' : l}
          </Text>
        ))}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#f5f4f0' },
  header: { padding: 16, gap: 6 },
  title: { fontSize: 20, fontWeight: '600', color: '#1a1a1a' },
  sub: { fontSize: 12, color: '#555' },
  button: { marginTop: 8, backgroundColor: '#1f5f8b', paddingVertical: 10, paddingHorizontal: 14, borderRadius: 8, alignSelf: 'flex-start' },
  buttonBusy: { backgroundColor: '#8a8a8a' },
  buttonText: { color: 'white', fontWeight: '600' },
  log: { flex: 1, backgroundColor: '#fff', margin: 12, borderRadius: 8 },
  logContent: { padding: 10 },
  line: { fontFamily: 'Menlo', fontSize: 10, color: '#222', marginBottom: 3 },
  bad: { color: '#a3201a' },
  good: { color: '#1b6b2a' },
});

export default App;
