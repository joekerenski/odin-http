package server

import "core:mem"
import "core:os"
import "core:sync"
import "core:thread"

// A bounded pool of OS threads for offloading blocking work (DB queries, auth, compression, etc.)
// from `nbio` server threads. Tasks answer via `respond_from_any_thread` or
// `stream_send_from_any_thread` / `stream_sse_from_any_thread`.
Worker_Task :: #type proc(user_data: rawptr)

Worker_Pool :: struct {
	mu:          sync.Mutex,
	cond:        sync.Cond,
	jobs:        []Worker_Job,
	head:        int,
	count:       int,
	max_queue:   int,
	workers:     []^thread.Thread,
	worker_count: int,
	stopping:    bool,
	running:     bool,
	allocator:   mem.Allocator,
}

@(private="file")
Worker_Job :: struct {
	task:      Worker_Task,
	user_data: rawptr,
}

// Creates a pool with `worker_count` threads (defaults to the CPU count) and a bounded queue of
// `max_queue` pending tasks. Returns false on allocation/thread creation failure; `pool` is left
// safe to destroy.
worker_pool_init :: proc(
	pool: ^Worker_Pool,
	worker_count := 0,
	max_queue := 1024,
	allocator := context.allocator,
) -> (ok: bool) {
	if pool.running { return false }
	pool^ = {}
	count := worker_count
	if count <= 0 { count = max(1, os.get_processor_core_count()) }
	queue_limit := max_queue
	if queue_limit <= 0 { queue_limit = 1024 }

	pool.allocator = allocator
	pool.max_queue = queue_limit

	jobs, jobs_err := make([]Worker_Job, queue_limit, allocator)
	if jobs_err != nil { return false }
	workers, workers_err := make([]^thread.Thread, count, allocator)
	if workers_err != nil {
		delete(jobs, allocator)
		return false
	}
	pool.jobs = jobs
	pool.workers = workers
	pool.running = true

	for _ in 0 ..< count {
		t := thread.create_and_start_with_poly_data(pool, worker_pool_main)
		if t == nil { break }
		pool.workers[pool.worker_count] = t
		pool.worker_count += 1
	}

	if pool.worker_count == 0 {
		pool.running = false
		delete(pool.jobs, pool.allocator)
		delete(pool.workers, pool.allocator)
		pool^ = {}
		return false
	}
	return true
}

// Stops accepting tasks, lets workers drain queued tasks, joins the threads and frees the pool.
// Safe to call on an uninitialized or already destroyed pool.
worker_pool_destroy :: proc(pool: ^Worker_Pool) {
	if pool == nil || !pool.running { return }
	{
		sync.mutex_lock(&pool.mu)
		pool.stopping = true
		sync.cond_broadcast(&pool.cond)
		sync.mutex_unlock(&pool.mu)
	}
	for i in 0 ..< pool.worker_count {
		t := pool.workers[i]
		if t != nil {
			thread.join(t)
			thread.destroy(t)
		}
	}
	delete(pool.jobs, pool.allocator)
	delete(pool.workers, pool.allocator)
	pool^ = {}
}

// Submits a task, returning false when the pool is not running or its queue is full. Does not block.
worker_pool_submit :: proc(pool: ^Worker_Pool, task: Worker_Task, user_data: rawptr = nil) -> bool {
	if pool == nil || !pool.running || task == nil { return false }
	sync.mutex_lock(&pool.mu)
	if pool.stopping || pool.count >= pool.max_queue {
		sync.mutex_unlock(&pool.mu)
		return false
	}
	tail := (pool.head + pool.count) % pool.max_queue
	pool.jobs[tail] = Worker_Job{task = task, user_data = user_data}
	pool.count += 1
	sync.cond_signal(&pool.cond)
	sync.mutex_unlock(&pool.mu)
	return true
}

@(private="file")
worker_pool_main :: proc(pool: ^Worker_Pool) {
	for {
		sync.mutex_lock(&pool.mu)
		for pool.count == 0 && !pool.stopping {
			sync.cond_wait(&pool.cond, &pool.mu)
		}
		if pool.stopping && pool.count == 0 {
			sync.mutex_unlock(&pool.mu)
			return
		}
		job := pool.jobs[pool.head]
		pool.head = (pool.head + 1) % pool.max_queue
		pool.count -= 1
		sync.mutex_unlock(&pool.mu)

		if job.task != nil {
			job.task(job.user_data)
		}
		free_all(context.temp_allocator)
	}
}
