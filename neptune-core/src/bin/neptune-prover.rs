#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::io::Read;
use std::io::Write;

use neptune_consensus::proof_abstractions::tasm::neptune_prover_job::NeptuneProverJob;
use neptune_consensus::proof_abstractions::tasm::prover_job::PROOF_PADDED_HEIGHT_TOO_BIG_PROCESS_OFFSET_ERROR_CODE;
use tasm_lib::triton_vm::aet::AlgebraicExecutionTrace;
use tasm_lib::triton_vm::config::overwrite_lde_trace_caching_to;
use tasm_lib::triton_vm::config::CacheDecision;
use tasm_lib::triton_vm::config::ENV_VAR_LDE_CACHE;
use tasm_lib::triton_vm::config::ENV_VAR_LDE_CACHE_NO_CACHE;
use tasm_lib::triton_vm::config::ENV_VAR_LDE_CACHE_WITH_CACHE;
use tasm_lib::triton_vm::prelude::Program;
use tasm_lib::triton_vm::proof::Claim;
use tasm_lib::triton_vm::proof::Proof;
use tasm_lib::triton_vm::stark::Stark;
use tasm_lib::triton_vm::vm::NonDeterminism;
use tasm_lib::triton_vm::vm::VM;
use thread_priority::set_current_thread_priority;
use thread_priority::ThreadPriority;

/// If set, turns this executable into a proxy for the given binary or command.
///
/// The variable can also be among a job's environment variables for a padded
/// height, in which case the given binary or command is offered the job, and
/// is expected to take it if the execution's padded height is one that the
/// job names it for; see [`offer_job_to_proxies`].
const NEPTUNE_PROVER_PROXY_ENV_VAR: &str = "NEPTUNE_PROVER_PROXY";

/// Set for the proxy and whatever it starts. If set, this executable does
/// the job itself, whatever else is set: a proxy that is, or ends up
/// starting, this executable would otherwise be handed the job again, and
/// again.
const NEPTUNE_PROVER_PROXIED_ENV_VAR: &str = "NEPTUNE_PROVER_PROXIED";

/// Sets process-level environment variables to tune Triton VM's performance.
///
/// This is used to toggle LDE (Low Degree Extension) caching and Rayon
/// parallelism  based on the specific resource requirements of the execution
/// trace. Besides setting the environment variables, this function also calls
/// a public function exposed by triton_vm to overwrite the LDE cache config --
/// just to make sure it was set correctly.
///
/// This function may not be called more than once and may not be called from a
/// concurrent or multi-threaded context.
fn set_environment_variables(env_vars: &[(String, String)]) {
    // Set environment variables for this spawned process only, does not apply
    // globally. Documentation of `set_var` shows it's for the currently
    // running process only.
    // This is only intended to set two environment variables: TVM_LDE_TRACE and
    // RAYON_NUM_THREADS, depending on the padded height of the algebraic
    // execution trace.
    for (key, value) in env_vars {
        eprintln!("TRACE: Setting env variable for Triton VM: {key}={value}");

        // SAFETY:
        // - "The exact requirement is: you must ensure that there are no
        //   other threads concurrently writing or reading(!) the
        //   environment through functions or global variables other than
        //   the ones in this module." At this place, this program is
        //   single-threaded. Generation of algebraic execution trace is
        //   done, and proving hasn't started yet.
        unsafe {
            std::env::set_var(key, value);
        }

        // In case Triton VM has already made the cache decision prior to
        // the environment variable being set here, we override it through
        // a publicly exposed function. This override ensures that the Triton
        // VM configuration agrees with the environment variable.
        if key == ENV_VAR_LDE_CACHE {
            let value = value.to_ascii_lowercase();
            let value = value.as_str();
            let decision = if value == ENV_VAR_LDE_CACHE_WITH_CACHE {
                Some(CacheDecision::Cache)
            } else if value == ENV_VAR_LDE_CACHE_NO_CACHE {
                Some(CacheDecision::NoCache)
            } else {
                None
            };

            if let Some(d) = decision {
                eprintln!("TRACE: overwriting cache lde trace to: {d:?}");
                overwrite_lde_trace_caching_to(d);
            }
        }
    }
}

/// Produce the algebraic execution trace using the reference (CPU)
/// implementation of Triton VM.
fn triton_vm_aet(
    program: Program,
    claim: &Claim,
    non_determinism: NonDeterminism,
) -> AlgebraicExecutionTrace {
    let (aet, _) = VM::trace_execution(program, (&claim.input).into(), non_determinism).unwrap();

    aet
}

/// Abort with the padded-height error code if the trace exceeds the cap;
/// otherwise prepare the process for proving at that height.
fn prepare_for_proving_at(log2_padded_height: u8, job: &NeptuneProverJob) {
    if job
        .max_log2_padded_height
        .is_some_and(|max| log2_padded_height > max)
    {
        eprintln!(
            "ERROR: Canceling prover because padded height exceeds max value of {}",
            job.max_log2_padded_height.unwrap()
        );

        // Exit with a specific error code
        std::process::exit(
            PROOF_PADDED_HEIGHT_TOO_BIG_PROCESS_OFFSET_ERROR_CODE + i32::from(log2_padded_height),
        );
    }

    // Set environment variables for this specific padded height
    let env_vars = job
        .env_vars
        .get(&log2_padded_height)
        .map(|x| x.to_owned())
        .unwrap_or_default();
    set_environment_variables(&env_vars);

    // run with a low priority so that neptune-core can remain responsive.
    set_current_thread_priority(ThreadPriority::Min).unwrap();
}

/// Execute the proof job in the current process (as opposed to delegating it to
/// another one).
fn execute_prover_job(job: NeptuneProverJob) -> Proof {
    let claim = job.claim.clone();
    let aet = triton_vm_aet(job.program.clone(), &job.claim, job.non_determinism.clone());
    prepare_for_proving_at(aet.padded_height().ilog2() as u8, &job);

    Stark::default().prove(&claim, &aet).unwrap()
}

/// The binaries or commands that the job's environment variables name as
/// proxy for some padded height, in the order of the padded heights, without
/// repetitions.
fn proxies_of(job: &NeptuneProverJob) -> Vec<String> {
    let mut log2_padded_heights = job.env_vars.keys().collect::<Vec<_>>();
    log2_padded_heights.sort();

    let mut proxies = vec![];
    for log2_padded_height in log2_padded_heights {
        for (key, value) in &job.env_vars[log2_padded_height] {
            let proxy = value.trim().to_owned();
            if key == NEPTUNE_PROVER_PROXY_ENV_VAR && !proxy.is_empty() && !proxies.contains(&proxy)
            {
                proxies.push(proxy);
            }
        }
    }

    proxies
}

/// The command that runs the given proxy.
fn proxy_command(prover_cmd: &str) -> std::process::Command {
    let mut cmd = if cfg!(unix) {
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(prover_cmd);
        cmd
    } else {
        let mut cmd = std::process::Command::new("cmd");
        cmd.arg("/C").arg(prover_cmd);
        cmd
    };
    cmd.env(NEPTUNE_PROVER_PROXIED_ENV_VAR, "1");

    cmd
}

/// What became of offering a job to a proxy.
#[derive(Debug, Clone, Eq, PartialEq)]
enum ProxyReply {
    /// The proxy took the job: a valid proof of the job's claim.
    Proof(Proof),

    /// The proxy reports that the padded height, given as its logarithm,
    /// exceeds the job's limit.
    PaddedHeightTooBig(u8),

    /// The proxy declined the job, or failed.
    NotTaken,
}

/// Offer the job to a proxy that the job's environment variables name for
/// some padded height.
///
/// The padded height is not known before the program has run, which takes a
/// while. Rather than running the program here to find out whether a proxy
/// is to be used, the proxy is asked first: it gets the entire job, runs the
/// program, and is expected to produce a proof only if the job names it for
/// the padded height it finds. Otherwise, it declines, by exiting with any
/// failure status.
///
/// The proxy is taken at its word only as far as that can be checked: its
/// proof must be a valid proof of the job's claim, and the padded height it
/// reports as too big must be beyond the job's limit. Anything else means
/// that the job is not taken.
fn offer_job_to_proxy(prover_cmd: &str, job: &NeptuneProverJob, job_as_json: &str) -> ProxyReply {
    eprintln!("INFO: Offering prover job to command: `{prover_cmd}`");

    let spawned = proxy_command(prover_cmd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            eprintln!("WARN: Failed to execute alternative prover command: {e}");
            return ProxyReply::NotTaken;
        }
    };

    // Write on another thread: the proxy may start writing its output before
    // it has read all of its input, or exit without reading any.
    let mut stdin = child.stdin.take().expect("stdin must be piped");
    let output = std::thread::scope(|scope| {
        scope.spawn(move || stdin.write_all(job_as_json.as_bytes()));
        child.wait_with_output()
    });
    let output = match output {
        Ok(output) => output,
        Err(e) => {
            eprintln!("WARN: Failed to wait for alternative prover command: {e}");
            return ProxyReply::NotTaken;
        }
    };

    let Some(exit_code) = output.status.code() else {
        eprintln!("WARN: `{prover_cmd}` was terminated without exit code");
        return ProxyReply::NotTaken;
    };

    if exit_code == 0 {
        let Ok(proof) = bincode::deserialize::<Proof>(&output.stdout) else {
            eprintln!("WARN: `{prover_cmd}` did not produce a proof");
            return ProxyReply::NotTaken;
        };
        if !tasm_lib::triton_vm::verify(Stark::default(), &job.claim, &proof) {
            eprintln!("WARN: `{prover_cmd}` produced an invalid proof");
            return ProxyReply::NotTaken;
        }

        return ProxyReply::Proof(proof);
    }

    // The same exit codes as this executable's: the padded height exceeds
    // the limit, whoever finds out.
    let reported_log2_padded_height = exit_code
        .checked_sub(PROOF_PADDED_HEIGHT_TOO_BIG_PROCESS_OFFSET_ERROR_CODE)
        .and_then(|log2_padded_height| u8::try_from(log2_padded_height).ok());
    if let (Some(log2_padded_height), Some(max)) =
        (reported_log2_padded_height, job.max_log2_padded_height)
    {
        // No trace is longer than 2^32 rows: any higher exit code means
        // something else.
        const MAX_LOG2_PADDED_HEIGHT: u8 = 32;
        if log2_padded_height > max && log2_padded_height <= MAX_LOG2_PADDED_HEIGHT {
            return ProxyReply::PaddedHeightTooBig(log2_padded_height);
        }
    }

    eprintln!("INFO: `{prover_cmd}` did not take the job (exit code: {exit_code})");
    ProxyReply::NotTaken
}

/// Entry point for the standalone prover process.
///
/// It consumes JSON-serialized task definitions from STDIN and produces
/// a binary-serialized Proof on STDOUT.
///
/// Uses standard error for logging purposes in the caller.
fn main() {
    eprintln!("DEBUG: Starting neptune-prover.");

    // No proxies for a proxy.
    let is_proxied = std::env::var_os(NEPTUNE_PROVER_PROXIED_ENV_VAR).is_some();

    // Check for a delegated prover, which could be a binary or a command. If
    // set, use that.
    if let Ok(prover_cmd) = std::env::var(NEPTUNE_PROVER_PROXY_ENV_VAR) {
        if !prover_cmd.trim().is_empty() && !is_proxied {
            eprintln!("INFO: Proxying prover job to command: `{prover_cmd}`");

            let exit_status = proxy_command(&prover_cmd)
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .status()
                .expect("ERROR: Failed to execute alternative prover command");

            std::process::exit(exit_status.code().unwrap_or(1));
        }
    }

    let mut job_as_json = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut job_as_json) {
        eprintln!("ERROR: Failed to read TritonVMProverJob from STDIN:\n{e}");
        std::process::exit(1);
    }
    let job: NeptuneProverJob = match serde_json::from_str(&job_as_json) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("ERROR: Failed to deserialize TritonVMProverJob from STDIN:\n{e}");
            std::process::exit(1);
        }
    };

    // The job itself can name proxies, for certain padded heights. Whatever
    // they do not take is done here.
    let mut proof_from_proxy = None;
    let proxies = if is_proxied { vec![] } else { proxies_of(&job) };
    for prover_cmd in proxies {
        match offer_job_to_proxy(&prover_cmd, &job, &job_as_json) {
            ProxyReply::Proof(proof) => {
                proof_from_proxy = Some(proof);
                break;
            }
            ProxyReply::PaddedHeightTooBig(log2_padded_height) => {
                eprintln!(
                    "ERROR: Canceling prover because padded height exceeds max value of {}",
                    job.max_log2_padded_height.unwrap()
                );
                std::process::exit(
                    PROOF_PADDED_HEIGHT_TOO_BIG_PROCESS_OFFSET_ERROR_CODE
                        + i32::from(log2_padded_height),
                );
            }
            ProxyReply::NotTaken => {}
        }
    }
    drop(job_as_json);
    let proof = proof_from_proxy.unwrap_or_else(|| execute_prover_job(job));
    let as_bytes = bincode::serialize(&proof).unwrap();

    eprintln!("DEBUG: neptune-prover: completed proof");

    // Write serialized proof to STDOUT.
    let mut stdout = std::io::stdout();
    stdout.write_all(&as_bytes).unwrap();
    stdout.flush().unwrap();
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod neptune_prover_tests {
    use neptune_consensus::proof_abstractions::triton_vm_env_vars::TritonVmEnvVars;
    use tasm_lib::triton_vm;
    use tasm_lib::triton_vm::isa::triton_asm;

    use super::*;

    #[test]
    fn setting_tvm_env_vars_works() {
        let program = triton_asm!(halt);
        let program = Program::new(&program);
        let claim = Claim::about_program(&program);
        let non_determinism = NonDeterminism::default();
        let max_log2_padded_height = None;
        let mut env_vars = TritonVmEnvVars::default();
        env_vars.insert(
            8,
            vec![
                (ENV_VAR_LDE_CACHE.to_owned(), "no_cache".to_owned()),
                ("RAYON_NUM_THREADS".to_owned(), "3".to_owned()),
            ],
        );
        let job = NeptuneProverJob {
            program,
            claim: claim.clone(),
            non_determinism,
            max_log2_padded_height,
            env_vars,
        };

        let proof = execute_prover_job(job);

        assert!(triton_vm::verify(Stark::default(), &claim, &proof));

        // Verify that env variables were actually set
        assert_eq!(
            "no_cache",
            std::env::var(ENV_VAR_LDE_CACHE).expect("Env variable for LDE trace must be set")
        );
        assert_eq!(
            "3",
            std::env::var("RAYON_NUM_THREADS").expect("Env variable for num threads must be set")
        );
    }

    #[test]
    fn proxies_are_those_of_the_padded_heights_env_vars() {
        let proxy = |cmd: &str| (NEPTUNE_PROVER_PROXY_ENV_VAR.to_owned(), cmd.to_owned());
        let mut env_vars = TritonVmEnvVars::default();
        env_vars.insert(24, vec![("RAYON_NUM_THREADS".to_owned(), "90".to_owned())]);
        env_vars.insert(22, vec![proxy("gpu-prover")]);
        env_vars.insert(21, vec![proxy("gpu-prover")]);
        env_vars.insert(12, vec![proxy("other-prover --fast"), proxy(" ")]);
        let program = Program::new(&triton_asm!(halt));
        let job = NeptuneProverJob {
            claim: Claim::about_program(&program),
            program,
            non_determinism: NonDeterminism::default(),
            max_log2_padded_height: None,
            env_vars,
        };

        assert_eq!(vec!["other-prover --fast", "gpu-prover"], proxies_of(&job));
    }

    /// A job for proving that the program that does nothing but halt halts,
    /// and its proof.
    fn halt_job_and_proof() -> (NeptuneProverJob, Proof) {
        let program = Program::new(&triton_asm!(halt));
        let job = NeptuneProverJob {
            claim: Claim::about_program(&program),
            program,
            non_determinism: NonDeterminism::default(),
            max_log2_padded_height: None,
            env_vars: TritonVmEnvVars::default(),
        };
        let proof = execute_prover_job(job.clone());

        (job, proof)
    }

    /// A file with the given content, in the directory for temporary files.
    #[cfg(unix)]
    fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
        let name = format!("neptune-prover-test-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();

        path
    }

    #[cfg(unix)]
    #[test]
    fn proof_of_proxy_is_accepted_iff_it_is_a_valid_proof_of_the_claim() {
        let (job, proof) = halt_job_and_proof();
        let job_as_json = serde_json::to_string(&job).unwrap();
        let offer = |cmd: &str| offer_job_to_proxy(cmd, &job, &job_as_json);

        let proof_file = temp_file("proof", &bincode::serialize(&proof).unwrap());
        let proof_file = proof_file.display();
        let takes_job = format!("cat > /dev/null; cat {proof_file}");
        assert_eq!(ProxyReply::Proof(proof.clone()), offer(&takes_job));

        // a proxy does not have to read the job
        assert_eq!(
            ProxyReply::Proof(proof.clone()),
            offer(&format!("cat {proof_file}"))
        );

        // not a proof
        assert_eq!(ProxyReply::NotTaken, offer("cat > /dev/null"));
        assert_eq!(ProxyReply::NotTaken, offer("cat > /dev/null; echo proof"));
        assert_eq!(ProxyReply::NotTaken, offer("cat"));

        // a proof, but not a valid one
        let mut invalid_proof = proof.clone();
        let last = invalid_proof.0.len() - 1;
        invalid_proof.0[last].increment();
        let invalid_proof_file = temp_file("invalid", &bincode::serialize(&invalid_proof).unwrap());
        let invalid_proof_file = invalid_proof_file.display();
        assert_eq!(
            ProxyReply::NotTaken,
            offer(&format!("cat {invalid_proof_file}"))
        );

        // a valid proof, but of another claim
        let other_program = Program::new(&triton_asm!(nop halt));
        let mut other_job = job.clone();
        other_job.claim = Claim::about_program(&other_program);
        other_job.program = other_program;
        let other_json = serde_json::to_string(&other_job).unwrap();
        assert_eq!(
            ProxyReply::NotTaken,
            offer_job_to_proxy(&takes_job, &other_job, &other_json)
        );

        // a proof that comes with a failure status does not count
        assert_eq!(
            ProxyReply::NotTaken,
            offer(&format!("cat {proof_file}; exit 1"))
        );

        std::fs::remove_file(proof_file.to_string()).unwrap();
        std::fs::remove_file(invalid_proof_file.to_string()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn proxy_gets_the_job_as_it_was_read() {
        let (mut job, _) = halt_job_and_proof();
        // more than a pipe holds, which a proxy that does not read must
        // not get stuck on
        job.non_determinism.individual_tokens = vec![Default::default(); 1 << 17];
        let job_as_json = serde_json::to_string(&job).unwrap();
        assert!(job_as_json.len() > 1 << 18);

        let copy = temp_file("job", &[]);
        let reply = offer_job_to_proxy(&format!("cat > {}", copy.display()), &job, &job_as_json);
        assert_eq!(ProxyReply::NotTaken, reply);
        assert_eq!(job_as_json, std::fs::read_to_string(&copy).unwrap());
        std::fs::remove_file(copy).unwrap();

        assert_eq!(
            ProxyReply::NotTaken,
            offer_job_to_proxy("exit 3", &job, &job_as_json)
        );
        assert_eq!(
            ProxyReply::NotTaken,
            offer_job_to_proxy("true", &job, &job_as_json)
        );
    }

    #[cfg(unix)]
    #[test]
    fn failing_proxy_does_not_take_the_job() {
        let (job, _) = halt_job_and_proof();
        let job_as_json = serde_json::to_string(&job).unwrap();
        let offer = |cmd: &str| offer_job_to_proxy(cmd, &job, &job_as_json);

        assert_eq!(ProxyReply::NotTaken, offer("exit 1"));
        assert_eq!(ProxyReply::NotTaken, offer("exit 3"));
        assert_eq!(ProxyReply::NotTaken, offer("/this/program/does/not/exist"));
        assert_eq!(ProxyReply::NotTaken, offer("kill -9 $$"));
        assert_eq!(ProxyReply::NotTaken, offer("kill -ABRT $$"));
    }

    #[cfg(unix)]
    #[test]
    fn proxy_can_only_report_padded_heights_beyond_the_limit_as_too_big() {
        let (mut job, _) = halt_job_and_proof();
        let offset = PROOF_PADDED_HEIGHT_TOO_BIG_PROCESS_OFFSET_ERROR_CODE;

        // without limit, nothing is too big
        let job_as_json = serde_json::to_string(&job).unwrap();
        let reply = offer_job_to_proxy(&format!("exit {}", offset + 21), &job, &job_as_json);
        assert_eq!(ProxyReply::NotTaken, reply);

        job.max_log2_padded_height = Some(20);
        let job_as_json = serde_json::to_string(&job).unwrap();
        let offer =
            |exit_code: i32| offer_job_to_proxy(&format!("exit {exit_code}"), &job, &job_as_json);
        assert_eq!(ProxyReply::PaddedHeightTooBig(21), offer(offset + 21));
        assert_eq!(ProxyReply::PaddedHeightTooBig(32), offer(offset + 32));
        assert_eq!(ProxyReply::NotTaken, offer(offset + 33));
        assert_eq!(ProxyReply::NotTaken, offer(offset + 20));
        assert_eq!(ProxyReply::NotTaken, offer(offset + 8));
        assert_eq!(ProxyReply::NotTaken, offer(offset));
        assert_eq!(ProxyReply::NotTaken, offer(offset - 1));
        assert_eq!(ProxyReply::NotTaken, offer(255));
    }

    #[test]
    fn make_halt_proof() {
        let program = triton_asm!(halt);
        let program = Program::new(&program);
        let claim = Claim::about_program(&program);
        let non_determinism = NonDeterminism::default();
        let max_log2_padded_height = None;
        let env_vars = TritonVmEnvVars::default();
        let job = NeptuneProverJob {
            program,
            claim: claim.clone(),
            non_determinism,
            max_log2_padded_height,
            env_vars,
        };
        let proof = execute_prover_job(job);

        assert!(triton_vm::verify(Stark::default(), &claim, &proof));
    }

    #[test]
    fn halt_program() {
        let program = triton_asm!(halt);
        let program = Program::new(&program);
        let claim = Claim::about_program(&program);
        let non_determinism = NonDeterminism::default();

        println!("{}", serde_json::to_string(&claim).unwrap());
        println!("{}", serde_json::to_string(&program).unwrap());
        println!("{}", serde_json::to_string(&non_determinism).unwrap());
    }
}
