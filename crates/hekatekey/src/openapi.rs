//! `hekatekey openapi`: write the OpenAPI document (`openapi.json`), or check
//! the committed one is current.

use std::process::ExitCode;

use crate::cli::OpenapiArgs;

pub fn render() -> Result<String, String> {
    let spec = hekatekey_server::openapi_spec();
    let mut rendered = serde_json::to_string_pretty(&spec)
        .map_err(|e| format!("serializing the OpenAPI document: {e}"))?;
    rendered.push('\n');
    Ok(rendered)
}

pub fn openapi(args: OpenapiArgs) -> Result<ExitCode, String> {
    let output = args.output.unwrap_or_else(|| "openapi.json".into());
    let command = "hekatekey openapi";
    let rendered = render()?;
    if !args.check {
        std::fs::write(&output, &rendered)
            .map_err(|e| format!("writing {}: {e}", output.display()))?;
        println!("wrote {} ({} bytes)", output.display(), rendered.len());
        return Ok(ExitCode::SUCCESS);
    }
    let committed = std::fs::read_to_string(&output).map_err(|e| {
        format!(
            "cannot read {}: {e}\nGenerate it with `{command}`.",
            output.display()
        )
    })?;
    if committed == rendered {
        println!("{} is up to date", output.display());
        Ok(ExitCode::SUCCESS)
    } else {
        Err(format!(
            "{} is stale: the routes and the committed document disagree. \
             Regenerate it with `{command}` and commit the result.",
            output.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_openapi_document_renders() {
        let rendered = render().unwrap();
        assert!(rendered.contains("\"/oauth/token\""));
        assert!(rendered.contains("\"/admin/unseal\""));
        assert!(!rendered.contains("\"/internal/"));
        assert!(rendered.ends_with('\n'));
    }
}
