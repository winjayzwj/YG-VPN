// Cross builds use the Windows system HLSL compiler on first use. The inputs
// are the exact embedded GPUI source and the same 16 entry points as build.rs.
fn compile_shader(name: &str) -> Result<Vec<u8>> {
    use windows::{Win32::Graphics::Direct3D::Fxc::*, core::PCSTR};
    let source = include_bytes!("shaders.hlsl");
    let (module, stage) = name.rsplit_once('_').unwrap();
    let (suffix, profile) = match stage {
        "vs" => ("vertex", c"vs_4_1"),
        "ps" => ("fragment", c"ps_4_1"),
        _ => anyhow::bail!("unknown GPUI shader {name}"),
    };
    let entry = std::ffi::CString::new(format!("{module}_{suffix}"))?;
    let mut blob = None;
    // Only fixed, compiled-in input is passed. Copy the result before dropping the COM blob.
    unsafe {
        D3DCompile(
            source.as_ptr().cast(),
            source.len(),
            PCSTR::null(),
            None,
            None,
            PCSTR(entry.as_ptr().cast()),
            PCSTR(profile.as_ptr().cast()),
            D3DCOMPILE_OPTIMIZATION_LEVEL3,
            0,
            &mut blob,
            None,
        )?;
        let blob = blob.ok_or_else(|| anyhow::anyhow!("empty shader {name}"))?;
        let n = blob.GetBufferSize();
        anyhow::ensure!(
            n > 0 && !blob.GetBufferPointer().is_null(),
            "empty shader {name}"
        );
        Ok(std::slice::from_raw_parts(blob.GetBufferPointer().cast::<u8>(), n).to_vec())
    }
}
macro_rules! compiled_shader {
    ($name:literal) => {{
        static CODE: std::sync::OnceLock<Result<Vec<u8>, String>> = std::sync::OnceLock::new();
        CODE.get_or_init(|| compile_shader($name).map_err(|e| e.to_string()))
            .as_deref()
            .map_err(|e| anyhow::anyhow!("{}: {e}", $name))?
    }};
}
