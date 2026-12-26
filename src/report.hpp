#pragma once

#include "analyzer.hpp"

#include <ostream>

// Explained adds why each finding matters and how to fix it, for people learning.
enum class Style { Brief, Explained };

void print_text(std::ostream& out, const Report& report, Style style);
void print_json(std::ostream& out, const Report& report);
