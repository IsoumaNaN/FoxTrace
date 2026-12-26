use oxc_ast::ast::{
    ArrowFunctionExpression, CallExpression, DoWhileStatement, Expression, ForStatement, Function,
    Program, StringLiteral, SwitchStatement, VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::types::{
    CallSiteFact, FunctionFact, SourceFacts, StringFact, VmDispatcherCandidate,
};

const MAX_FUNCTIONS: usize = 2_000;
const MAX_CALL_SITES: usize = 4_000;
const MAX_STRINGS: usize = 2_000;
const MAX_DISPATCHERS: usize = 256;
const MAX_SNIPPET_BYTES: usize = 160;

pub(crate) fn safe_slice(source: &str, span: Span) -> &str {
    let start = (span.start as usize).min(source.len());
    let end = (span.end as usize).min(source.len());
    if start <= end && source.is_char_boundary(start) && source.is_char_boundary(end) {
        &source[start..end]
    } else {
        ""
    }
}

fn truncate_snippet(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= MAX_SNIPPET_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_SNIPPET_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

struct FactsCollector<'src> {
    source: &'src str,
    facts: SourceFacts,
    loop_stack: Vec<&'static str>,
}

impl<'src> FactsCollector<'src> {
    fn new(source: &'src str, symbol_count: usize) -> Self {
        Self {
            source,
            facts: SourceFacts {
                symbol_count,
                ..SourceFacts::default()
            },
            loop_stack: Vec::new(),
        }
    }
}

impl<'a> Visit<'a> for FactsCollector<'_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        if self.facts.functions.len() < MAX_FUNCTIONS {
            let name = func
                .id
                .as_ref()
                .map(|id| id.name.as_str().to_owned())
                .unwrap_or_else(|| "<anonymous>".to_owned());
            self.facts.functions.push(FunctionFact {
                name,
                start: func.span.start,
                end: func.span.end,
                param_count: func.params.items.len(),
                is_async: func.r#async,
                is_generator: func.generator,
            });
        }
        walk::walk_function(self, func, flags);
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if self.facts.functions.len() < MAX_FUNCTIONS
            && let (Some(ident), Some(Expression::ArrowFunctionExpression(arrow))) =
                (decl.id.get_binding_identifier(), decl.init.as_ref())
        {
            self.record_arrow(ident.name.as_str(), arrow);
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.facts.call_sites.len() < MAX_CALL_SITES {
            let callee = truncate_snippet(safe_slice(self.source, call.callee.span()));
            self.facts.call_sites.push(CallSiteFact {
                callee,
                arg_count: call.arguments.len(),
                start: call.span.start,
                end: call.span.end,
            });
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if self.facts.strings.len() < MAX_STRINGS {
            let value = match lit.value.as_str() {
                Some(s) => truncate_snippet(s),
                None => truncate_snippet(safe_slice(self.source, lit.span)),
            };
            self.facts.strings.push(StringFact {
                value,
                start: lit.span.start,
                end: lit.span.end,
            });
        }
        walk::walk_string_literal(self, lit);
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.loop_stack.push("while");
        walk::walk_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.loop_stack.push("do_while");
        walk::walk_do_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.loop_stack.push("for");
        walk::walk_for_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS {
            let case_count = stmt.cases.len();
            if let Some(loop_kind) = self.loop_stack.last().copied() {
                if case_count >= 2 {
                    let discriminant =
                        truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                    self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                        kind: "loop_switch_dispatcher".to_owned(),
                        loop_kind: loop_kind.to_owned(),
                        switch_cases: case_count,
                        start: stmt.span.start,
                        end: stmt.span.end,
                        discriminant,
                    });
                }
            } else if case_count >= 8 {
                let discriminant =
                    truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "large_switch_table".to_owned(),
                    loop_kind: "none".to_owned(),
                    switch_cases: case_count,
                    start: stmt.span.start,
                    end: stmt.span.end,
                    discriminant,
                });
            }
        }
        walk::walk_switch_statement(self, stmt);
    }
}

impl FactsCollector<'_> {
    fn record_arrow(&mut self, name: &str, arrow: &ArrowFunctionExpression<'_>) {
        self.facts.functions.push(FunctionFact {
            name: name.to_owned(),
            start: arrow.span.start,
            end: arrow.span.end,
            param_count: arrow.params.items.len(),
            is_async: arrow.r#async,
            is_generator: false,
        });
    }
}

pub fn extract_facts(source: &str, program: &Program<'_>) -> SourceFacts {
    let semantic_ret = SemanticBuilder::new().build(program);
    let symbol_count = semantic_ret.semantic.scoping().symbol_ids().count();
    let mut collector = FactsCollector::new(source, symbol_count);
    collector.visit_program(program);
    collector.facts
}
