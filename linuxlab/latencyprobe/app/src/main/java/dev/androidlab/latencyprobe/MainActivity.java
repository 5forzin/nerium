package dev.androidlab.latencyprobe;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Runs the native latency measurement once per launch and shows the result. */
public class MainActivity extends Activity {
    static {
        System.loadLibrary("latencyprobe");
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setTextSize(10);
        setContentView(view);
        int count = integer("rounds", 8);
        int delay = integer("delay_ms", 0);
        new Thread(() -> {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            final String result = run(count);
            runOnUiThread(() -> view.setText(result));
        }, "latency").start();
    }

    private int integer(String name, int fallback) {
        String value = getIntent().getStringExtra(name);
        return value == null ? fallback : Integer.parseInt(value);
    }

    public static native String run(int rounds);
}
