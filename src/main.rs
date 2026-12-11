fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `relay 1234` shows the connections of that process, `relay github` starts with that
    // search.
    relay::run(std::env::args().nth(1))
}
