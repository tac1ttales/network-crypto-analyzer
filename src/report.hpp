#pragma once

#include "analyzer.hpp"

#include <ostream>
#include <string_view>

// Explained adds why each finding matters and how to fix it, for people learning.
enum class Style { Brief, Explained };

// Text from a capture, such as a server name, was chosen by a stranger. Printed
// as is, control characters in it could rewrite the analyst's terminal.
std::string printable(std::string_view text);

// Prints why a finding matters and how to fix it, indented.
void print_explanation(std::ostream& out, const std::string& code);

void print_text(std::ostream& out, const Report& report, Style style);
void print_json(std::ostream& out, const Report& report);
