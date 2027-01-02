package com.github.secretnarwhal.securechats.protocol

import java.util.concurrent.Executor

/**
 * A value that is there later. All callbacks run on the [executor], so with one thread they never run at the same time.
 * Coroutines and Rx can't be used for this: Discord has its own copies of them, with other names.
 */
class Promise<T>(private val executor: Executor) {
    private val callbacks = ArrayList<Runnable>()
    private var isDone = false
    private var value: T? = null
    private var error: Throwable? = null

    fun resolve(value: T) = finish(value, null)

    fun reject(error: Throwable) = finish(null, error)

    private fun finish(value: T?, error: Throwable?) {
        synchronized(this) {
            if (isDone) return
            isDone = true
            this.value = value
            this.error = error
        }
        for (callback in callbacks) executor.execute(callback)
    }

    fun whenDone(onValue: (T) -> Unit, onError: (Throwable) -> Unit) {
        val callback = Runnable {
            val failure = error
            @Suppress("UNCHECKED_CAST")
            if (failure == null) onValue(value as T) else onError(failure)
        }
        synchronized(this) {
            if (!isDone) {
                callbacks.add(callback)
                return
            }
        }
        executor.execute(callback)
    }

    fun <R> then(next: (T) -> Promise<R>): Promise<R> {
        val result = Promise<R>(executor)
        whenDone({ result.follow { next(it) } }, { result.reject(it) })
        return result
    }

    fun <R> map(change: (T) -> R): Promise<R> {
        val result = Promise<R>(executor)
        whenDone({ result.attempt { change(it) } }, { result.reject(it) })
        return result
    }

    /** Runs this after the promise, also if it failed */
    fun always(action: () -> Unit): Promise<T> {
        val result = Promise<T>(executor)
        whenDone({ result.attempt { it.also { action() } } }, { error ->
            action()
            result.reject(error)
        })
        return result
    }

    fun recover(change: (Throwable) -> T): Promise<T> {
        val result = Promise<T>(executor)
        whenDone({ result.resolve(it) }, { error -> result.attempt { change(error) } })
        return result
    }

    private fun attempt(task: () -> T) {
        val value = try {
            task()
        } catch (error: Throwable) {
            return reject(error)
        }
        resolve(value)
    }

    private fun follow(task: () -> Promise<T>) {
        val next = try {
            task()
        } catch (error: Throwable) {
            return reject(error)
        }
        next.whenDone({ resolve(it) }, { reject(it) })
    }
}

class Promises(private val executor: Executor) {
    val done: Promise<Unit> = Promise<Unit>(executor).apply { resolve(run { }) }

    fun <T> create() = Promise<T>(executor)

    fun <T> resolved(value: T) = Promise<T>(executor).apply { resolve(value) }

    fun <T> rejected(error: Throwable) = Promise<T>(executor).apply { reject(error) }

    /** Runs the task on the executor */
    fun <T> start(task: () -> Promise<T>): Promise<T> = done.then { task() }

    fun <T> all(promises: List<Promise<T>>): Promise<List<T>> = each(promises) { it }

    /** One after the other */
    fun <T, R> each(items: List<T>, task: (T) -> Promise<R>): Promise<List<R>> {
        val results = ArrayList<R>()
        var last = done
        for (item in items) last = last.then { task(item) }.map { results += it }
        return last.map { results }
    }
}
