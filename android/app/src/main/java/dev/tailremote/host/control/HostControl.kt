package dev.tailremote.host.control

import android.os.SystemClock

/**
 * Process-global input-control arbiter for the Android host. The lease/epoch/counters are
 * deliberately shared across sharing periods in one host process (host restart resets
 * them); live sessions are removed when their SessionManager ends them.
 *
 * [attachDeliverySink] is installed by HostService and must only post work to its
 * non-blocking input worker; the arbiter calls it while holding its lock to preserve FIFO
 * ordering with lease transitions.
 */
object HostControl {
    @Volatile private var deliverySink: ((ControlDelivery) -> Unit)? = null

    val arbiter: ControlArbiter by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        ControlArbiter(
            nowMonoMs = { SystemClock.elapsedRealtime() },
            nowWallMs = { System.currentTimeMillis() },
            onDelivery = { delivery -> deliverySink?.invoke(delivery) }
        )
    }

    fun attachDeliverySink(sink: ((ControlDelivery) -> Unit)?) {
        deliverySink = sink
    }
}
