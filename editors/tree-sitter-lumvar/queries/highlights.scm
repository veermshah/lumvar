; Keywords
[
  "model"
  "prefix"
  "tool"
  "schema"
  "const"
  "import"
  "fn"
  "let"
  "return"
  "break"
  "fork"
  "gen"
  "max"
  "as"
  "json"
  "choice"
  "stop"
  "drop"
  "splice"
  "at"
  "with"
  "speculate"
  "quarantine"
  "commit"
  "rollback"
  "if"
  "else"
  "for"
  "in"
  "open"
] @keyword

; Security attributes and information-flow labels
(attribute) @attribute
(flow_label) @attribute.builtin

; Types
[
  "str"
  "int"
  "float"
  "bool"
  "Ctx"
] @type.builtin

; Declarations & calls
(fn_decl name: (identifier) @function)
(tool_decl name: (identifier) @function.builtin)
(model_decl name: (identifier) @type)
(prefix_decl name: (identifier) @constant)
(schema_decl name: (identifier) @type)
(const_decl name: (identifier) @constant)
(call_expr (identifier) @function.call)
(field_expr (identifier) @property)

; Literals & comments
(string) @string
(integer) @number
(float) @number.float
(number_with_unit) @number
(boolean) @boolean
(line_comment) @comment

; Operators
[
  "++"
  "|>"
  "->"
  "=="
  "!="
  "<="
  ">="
  "<"
  ">"
  "&&"
  "||"
  "+"
  "-"
  "*"
  "/"
  "="
] @operator
