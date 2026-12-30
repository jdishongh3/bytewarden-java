JAVAC ?= javac
JAVA  ?= java
JAR   ?= jar
JDEPS ?= jdeps

JAVAC_FLAGS := --release 21 -Xlint:all -Werror -encoding UTF-8
BUILD_DIR   := build
CLASSES_DIR := $(BUILD_DIR)/classes
TEST_DIR    := $(BUILD_DIR)/test-classes
TARGET_JAR  := bytewarden.jar

MAIN_SRCS := $(shell find src -name '*.java' | sort)
TEST_SRCS := $(shell find tests -name '*.java' | sort)

.PHONY: all jar test agent-test jdeps-check check clean

all: jar

jar: $(TARGET_JAR)

$(TARGET_JAR): $(MAIN_SRCS)
	@mkdir -p $(CLASSES_DIR)
	$(JAVAC) $(JAVAC_FLAGS) -d $(CLASSES_DIR) $(MAIN_SRCS)
	@printf "Manifest-Version: 1.0\nMain-Class: io.bytewarden.cli.Main\nPremain-Class: io.bytewarden.agent.ByteWardenAgent\nAgent-Class: io.bytewarden.agent.ByteWardenAgent\nCan-Retransform-Classes: true\nCan-Redefine-Classes: true\n" > $(BUILD_DIR)/MANIFEST.MF
	$(JAR) cfm $(TARGET_JAR) $(BUILD_DIR)/MANIFEST.MF -C $(CLASSES_DIR) .

test: $(TARGET_JAR) $(TEST_SRCS)
	@mkdir -p $(TEST_DIR)
	$(JAVAC) $(JAVAC_FLAGS) -cp $(TARGET_JAR) -d $(TEST_DIR) $(TEST_SRCS)
	$(JAVA) -Xverify:all -ea -cp $(TEST_DIR):$(TARGET_JAR) io.bytewarden.ByteWardenTest

agent-test: $(TARGET_JAR) $(TEST_SRCS)
	@mkdir -p $(TEST_DIR)
	$(JAVAC) $(JAVAC_FLAGS) -cp $(TARGET_JAR) -d $(TEST_DIR) $(TEST_SRCS)
	$(JAVA) -Xverify:all -ea -javaagent:$(TARGET_JAR)=prefix=sandbox/ -cp $(TEST_DIR):$(TARGET_JAR) io.bytewarden.ByteWardenTest --live-agent

jdeps-check: $(TARGET_JAR)
	$(JDEPS) -s $(TARGET_JAR)

check: jar test agent-test jdeps-check
	$(JAVA) -Xverify:all -jar $(TARGET_JAR) chaos
	$(JAVA) -Xverify:all -jar $(TARGET_JAR) bench

clean:
	rm -rf $(BUILD_DIR) $(TARGET_JAR)
