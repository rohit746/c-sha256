CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2
TARGET = sha256_test
SOURCES = sha256.c
HEADERS = sha256.h

# Default target
all: $(TARGET)

# Build the test executable
$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES)

# Run tests
test: $(TARGET)
	./$(TARGET)

# Debug build
debug: CFLAGS += -g -DDEBUG
debug: $(TARGET)

# Clean build artifacts
clean:
	rm -f $(TARGET) *.o core

# Install (copy headers to system location - requires sudo)
install: sha256.h
	@echo "Installing sha256.h to /usr/local/include/"
	@sudo cp sha256.h /usr/local/include/

# Uninstall
uninstall:
	@echo "Removing sha256.h from /usr/local/include/"
	@sudo rm -f /usr/local/include/sha256.h

# Check code style and potential issues
check: $(SOURCES) $(HEADERS)
	@echo "Running static analysis..."
	@which cppcheck > /dev/null && cppcheck --enable=all --std=c99 $(SOURCES) || echo "cppcheck not found, skipping static analysis"

# Show help
help:
	@echo "Available targets:"
	@echo "  all       - Build the test executable (default)"
	@echo "  test      - Build and run tests"
	@echo "  debug     - Build with debug symbols"
	@echo "  clean     - Remove build artifacts"
	@echo "  install   - Install header to system (requires sudo)"
	@echo "  uninstall - Remove header from system (requires sudo)"
	@echo "  check     - Run static analysis (requires cppcheck)"
	@echo "  help      - Show this help message"

.PHONY: all test debug clean install uninstall check help
