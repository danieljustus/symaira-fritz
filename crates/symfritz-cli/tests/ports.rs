#![deny(unsafe_code)]

use symfritz_cli::cli;

#[test]
fn ports_surface_is_registered() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/ports/contracts.json")).unwrap();
    let mut tree = cli::command();
    let ports = tree.find_subcommand_mut("ports").unwrap();
    let help = &fixture["root_help_additions"]["ports"];
    assert_eq!(ports.get_about().unwrap().to_string(), *help);
    assert_eq!(ports.get_visible_aliases().count(), 0);
    let aliases: Vec<_> = ports.get_all_aliases().collect();
    assert_eq!(serde_json::json!(aliases), fixture["hidden_aliases"]);

    let tools = symfritz_mcp::tool_definitions();
    let tool = serde_json::to_value(tools.last().unwrap()).unwrap();
    assert_eq!(tool["name"], fixture["mcp_appended_tools"][0]);
    assert_eq!(tool["annotations"]["readOnlyHint"], true);
    assert_eq!(tool["annotations"]["destructiveHint"], false);
}
