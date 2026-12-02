package com.voidvault.vault

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    // Аналог WDA_EXCLUDEFROMCAPTURE: окно исключается из скриншотов и записи
    // экрана на уровне Android. Это защита от случайной утечки, не от камеры.
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
  }
}
