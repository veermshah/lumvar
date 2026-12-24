/// Tree-sitter grammar for Lumvar (`.lum`).
/// See https://lumvar.veermickey.com for the language reference.

module.exports = grammar({
  name: "lumvar",

  extras: ($) => [/\s/, $.line_comment],

  word: ($) => $.identifier,

  rules: {
    source_file: ($) => repeat($._item),

    _item: ($) =>
      choice(
        $.import_decl,
        $.model_decl,
        $.prefix_decl,
        $.tool_decl,
        $.schema_decl,
        $.const_decl,
        $.fn_decl,
      ),

    import_decl: ($) => seq("import", $.string, optional(";")),

    attribute: ($) =>
      seq(
        "@",
        field("name", $.identifier),
        optional(seq("(", commaSep($.attribute_arg), ")")),
      ),

    attribute_arg: ($) =>
      seq(
        field("key", $.identifier),
        choice("=", "<="),
        field("value", choice($.number_with_unit, $.float, $.integer)),
      ),

    model_decl: ($) =>
      seq(
        repeat($.attribute),
        "model",
        field("name", $.identifier),
        "=",
        field("id", $.string),
        optional(seq("{", commaSep($.model_field), optional(","), "}")),
      ),

    model_field: ($) =>
      seq(
        field("key", $.identifier),
        ":",
        field("value", choice($.float, $.integer, $.boolean, $.identifier)),
      ),

    prefix_decl: ($) =>
      seq(
        "prefix",
        field("name", $.identifier),
        ":",
        field("model", $.identifier),
        "=",
        field("text", $.string),
      ),

    tool_decl: ($) =>
      seq(
        repeat($.attribute),
        "tool",
        field("name", $.identifier),
        $.param_list,
        "->",
        field("return_type", $.type_expr),
      ),

    schema_decl: ($) =>
      seq(
        "schema",
        field("name", $.identifier),
        "{",
        commaSep($.schema_field),
        optional(","),
        "}",
      ),

    schema_field: ($) =>
      seq(field("name", $.identifier), ":", field("type", $.type_expr)),

    const_decl: ($) =>
      seq("const", field("name", $.identifier), "=", field("value", $._expr)),

    fn_decl: ($) =>
      seq(
        repeat($.attribute),
        "fn",
        field("name", $.identifier),
        $.param_list,
        optional(seq("->", field("return_type", $.type_expr))),
        $.block,
      ),

    param_list: ($) => seq("(", commaSep($.param), optional(","), ")"),

    param: ($) =>
      seq(field("name", $.identifier), ":", field("type", $.type_expr)),

    flow_label: ($) =>
      seq("@", choice("trusted", "untrusted", "secret", "public")),

    type_expr: ($) =>
      seq(
        choice(
          seq("str", optional(seq("<=", $.integer))),
          "int",
          "float",
          "bool",
          seq("Ctx", "<", $.identifier, ">"),
          seq("(", commaSep($.type_expr), ")"),
          seq("[", $.type_expr, ";", "<=", $.integer, "]"),
          $.identifier,
        ),
        repeat($.flow_label),
      ),

    block: ($) => seq("{", repeat($._stmt), "}"),

    _stmt: ($) =>
      choice(
        $.let_stmt,
        $.return_stmt,
        $.break_stmt,
        $.commit_stmt,
        $.rollback_stmt,
        $.drop_stmt,
        $.if_stmt,
        $.for_stmt,
        $.expr_stmt,
      ),

    let_stmt: ($) =>
      seq(
        "let",
        field("pattern", choice($.identifier, $.tuple_pattern)),
        optional(seq(":", $.type_expr)),
        "=",
        $._expr,
        optional(";"),
      ),

    tuple_pattern: ($) => seq("(", commaSep($.identifier), ")"),

    return_stmt: ($) => seq("return", optional($._expr), optional(";")),
    break_stmt: ($) => seq("break", optional(";")),
    commit_stmt: ($) => seq("commit", $._expr, optional(";")),
    rollback_stmt: ($) => seq("rollback", $._expr, optional(";")),
    drop_stmt: ($) => seq("drop", $._expr, optional(";")),

    if_stmt: ($) =>
      seq(
        "if",
        $._expr,
        $.block,
        optional(seq("else", choice($.if_stmt, $.block))),
      ),

    for_stmt: ($) =>
      seq(
        "for",
        field("var", $.identifier),
        "in",
        choice(seq($._expr, "..", $._expr), $._expr),
        $.block,
      ),

    expr_stmt: ($) => seq($._expr, optional(";")),

    _expr: ($) =>
      choice(
        $.open_expr,
        $.fork_expr,
        $.gen_expr,
        $.splice_expr,
        $.speculate_expr,
        $.quarantine_expr,
        $.call_expr,
        $.field_expr,
        $.binary_expr,
        $.unary_expr,
        $.tuple_expr,
        $.list_expr,
        $.identifier,
        $.string,
        $.float,
        $.integer,
        $.boolean,
      ),

    open_expr: ($) => seq("open", $.identifier),
    fork_expr: ($) => seq("fork", $._expr),

    gen_expr: ($) =>
      prec.right(
        seq(
          "gen",
          $._expr,
          "max",
          $._expr,
          optional(seq("as", choice($.choice_constraint, $.json_constraint))),
          optional(seq("stop", $.string)),
        ),
      ),

    choice_constraint: ($) =>
      seq("choice", "[", commaSep($.string), optional(","), "]"),
    json_constraint: ($) => seq("json", "<", $.identifier, ">"),

    splice_expr: ($) =>
      seq("splice", $._expr, "at", $.identifier, "with", $._expr),

    speculate_expr: ($) => seq("speculate", $._expr, $.block),
    quarantine_expr: ($) => seq("quarantine", $._expr, $.block),

    call_expr: ($) =>
      prec(8, seq($.identifier, "(", commaSep($._expr), optional(","), ")")),
    field_expr: ($) => prec(9, seq($._expr, ".", $.identifier)),
    unary_expr: ($) => prec(7, seq(choice("!", "-"), $._expr)),
    binary_expr: ($) =>
      prec.left(
        5,
        seq(
          $._expr,
          choice("++", "|>", "==", "!=", "<=", ">=", "<", ">", "&&", "||", "+", "-", "*", "/"),
          $._expr,
        ),
      ),

    tuple_expr: ($) => seq("(", commaSep($._expr), ")"),
    list_expr: ($) => seq("[", commaSep($._expr), optional(","), "]"),

    boolean: ($) => choice("true", "false"),
    integer: ($) => /\d+/,
    float: ($) => /\d+\.\d+/,
    number_with_unit: ($) => /\d+[A-Za-z]+/,
    string: ($) => seq('"', repeat(choice(/[^"\\]/, /\\./)), '"'),
    identifier: ($) => /[A-Za-z_][A-Za-z0-9_]*/,
    line_comment: ($) => token(seq("//", /.*/)),
  },
});

function commaSep(rule) {
  return optional(seq(rule, repeat(seq(",", rule))));
}
