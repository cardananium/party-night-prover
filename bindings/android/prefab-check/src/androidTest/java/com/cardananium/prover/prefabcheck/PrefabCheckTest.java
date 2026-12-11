package com.cardananium.prover.prefabcheck;

import static org.junit.Assert.assertTrue;

import android.util.Log;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class PrefabCheckTest {
    @Test
    public void loadsLibpnpThroughThePrefabPackage() {
        String version = PrefabCheck.version();
        Log.i("PnpPrefabCheck", "pnp_version() = " + version);
        assertTrue("pnp_version() = " + version, version.matches("[0-9]+\\.[0-9]+\\.[0-9]+.*"));
    }
}
