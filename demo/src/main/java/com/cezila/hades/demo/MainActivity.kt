package com.cezila.hades.demo

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.cezila.hades.Hades
import com.cezila.hades.HadesException
import com.cezila.hades.demo.ui.theme.HadeswhiteboxTheme
import javax.crypto.AEADBadTagException

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // One small payload: decrypted on the main thread, by the thread that owns the instance.
        val result = try {
            val payload = DemoPayload.fromAssets(assets)
            val envDom = assets.open("env_dom.bin").use { it.readBytes() }
            Hades.init(this, rootBundle(this)).use { h ->
                h.provision(envDom) // bind the protected domain over the root (docs/harden.md §3)
                "Decrypted:\n\n" + String(payload.open(h), Charsets.UTF_8)
            }
        } catch (e: AEADBadTagException) {
            "The payload failed GCM authentication."
        } catch (e: HadesException) {
            "Hades refused the input: ${e.javaClass.simpleName}."
        }
        setContent {
            HadeswhiteboxTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    DemoScreen(result, Modifier.padding(innerPadding))
                }
            }
        }
    }
}

@Composable
fun DemoScreen(result: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier.padding(16.dp)) {
        Text("Hades demo", style = MaterialTheme.typography.headlineSmall)
        Text(
            "A backend wrapped an AES-256 key under this app's root key and encrypted a message " +
                "with it. The app unwrapped the key into the Hades domain and decrypted the message " +
                "without the key ever existing in the clear. The root key is the published FIPS-197 " +
                "example key: this build demonstrates the flow and protects nothing.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(vertical = 12.dp),
        )
        Text(result, style = MaterialTheme.typography.bodyLarge)
    }
}

@Preview(showBackground = true)
@Composable
fun DemoScreenPreview() {
    HadeswhiteboxTheme {
        DemoScreen("Decrypted:\n\n…")
    }
}
