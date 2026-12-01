package com.cezila.hades_whitebox

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import com.cezila.hades.HadesNative
import com.cezila.hades_whitebox.ui.theme.HadeswhiteboxTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            HadeswhiteboxTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    val nativeMessage = remember { HadesNative.selfTest() }
                    NativeStatus(
                        text = nativeMessage,
                        modifier = Modifier.padding(innerPadding)
                    )
                }
            }
        }
    }
}

@Composable
fun NativeStatus(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        modifier = modifier
    )
}

@Preview(showBackground = true)
@Composable
fun NativeStatusPreview() {
    // The preview can't load libhades.so, so it uses a placeholder.
    HadeswhiteboxTheme {
        NativeStatus("hades native OK (preview)")
    }
}
