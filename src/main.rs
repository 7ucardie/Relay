fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arg = std::env::args().nth(1);
    // Patina starts Relay this way to draw it inside its own window.
    if arg.as_deref() == Some(relay::module::ARG) {
        return Ok(relay::serve_module()?);
    }
    // `relay 1234` shows the connections of that process, `relay github` starts with that
    // search.
    relay::run(arg)
}
