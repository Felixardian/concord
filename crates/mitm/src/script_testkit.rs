use std::future::Future;
use std::pin::Pin;

use super::*;

pub type Behavior = Arc<
    dyn Fn(
            ScriptInvocation,
            Grant,
        ) -> Pin<Box<dyn Future<Output = Result<ScriptResult, ScriptError>> + Send>>
        + Send
        + Sync,
>;

pub struct FakeProgram(pub Behavior);

#[async_trait]
impl ScriptProgram for FakeProgram {
    async fn run(
        &self,
        invocation: ScriptInvocation,
        grant: Grant,
    ) -> Result<ScriptResult, ScriptError> {
        (self.0)(invocation, grant).await
    }
}

pub fn sync_program(
    f: impl Fn(&ScriptInvocation) -> Result<ScriptResult, ScriptError> + Send + Sync + 'static,
) -> Arc<dyn ScriptProgram> {
    granted_program(move |invocation, _| f(invocation))
}

pub fn granted_program(
    f: impl Fn(&ScriptInvocation, &Grant) -> Result<ScriptResult, ScriptError> + Send + Sync + 'static,
) -> Arc<dyn ScriptProgram> {
    Arc::new(FakeProgram(Arc::new(move |invocation, grant| {
        let result = f(&invocation, &grant);
        Box::pin(async move { result })
    })))
}

/// Compiles a script by looking its source up.
#[derive(Default)]
pub struct FakeRuntime(pub HashMap<String, Arc<dyn ScriptProgram>>);

impl ScriptRuntime for FakeRuntime {
    fn compile(
        &self,
        _name: &str,
        source: &[u8],
        _memory_limit: usize,
    ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        let key = String::from_utf8_lossy(source).into_owned();
        self.0
            .get(&key)
            .cloned()
            .ok_or_else(|| CompileError(format!("SyntaxError: {key}")))
    }
}

/// Writes each script into `resources` under its source and returns a host
/// that compiles them.
pub fn host_with(
    resources: &Path,
    scripts: Vec<(&str, Arc<dyn ScriptProgram>)>,
) -> Arc<ScriptHost> {
    std::fs::create_dir_all(resources).unwrap();
    let mut runtime = FakeRuntime::default();
    for (source, program) in scripts {
        std::fs::write(resources.join(format!("{source}.js")), source).unwrap();
        runtime.0.insert(source.to_string(), program);
    }
    Arc::new(ScriptHost::new(Some(Arc::new(runtime))))
}
