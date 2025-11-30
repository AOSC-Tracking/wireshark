# ABICheck.cmake
#
# Add targets for ABI compliance checking using libabigail
#
# Provides two targets:
#   abi-dump:  Generate ABI dumps for all libraries (for creating baselines)
#   abi-check: Check current libraries against baseline ABI dumps
#
# Usage:
#   cmake -DENABLE_ABI_CHECK=ON ..
#   ninja abi-dump    # Generate new baseline
#   ninja abi-check   # Check against baseline
#
# SPDX-License-Identifier: GPL-2.0-or-later

option(ENABLE_ABI_CHECK "Enable ABI compliance checking targets" OFF)

if(ENABLE_ABI_CHECK)
	find_program(ABIDW_EXECUTABLE abidw
		DOC "Path to abidw from libabigail"
	)
	find_program(ABIDIFF_EXECUTABLE abidiff
		DOC "Path to abidiff from libabigail"
	)

	if(NOT ABIDW_EXECUTABLE)
		message(WARNING "abidw not found - ABI checking disabled. Install libabigail.")
		set(ENABLE_ABI_CHECK OFF)
	elseif(NOT ABIDIFF_EXECUTABLE)
		message(WARNING "abidiff not found - ABI checking disabled. Install libabigail.")
		set(ENABLE_ABI_CHECK OFF)
	else()
		message(STATUS "ABI checking enabled using libabigail")
		message(STATUS "  abidw: ${ABIDW_EXECUTABLE}")
		message(STATUS "  abidiff: ${ABIDIFF_EXECUTABLE}")
	endif()
endif()

if(ENABLE_ABI_CHECK)
	# Baseline directory in source tree
	set(ABI_BASELINE_DIR "${CMAKE_SOURCE_DIR}/abi/${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}")

	# Output directory for generated dumps
	set(ABI_OUTPUT_DIR "${CMAKE_BINARY_DIR}/abi")

	# Common abidw flags to ensure portable ABI dumps
	set(ABIDW_FLAGS
		--no-corpus-path
		--no-comp-dir-path
	)

	# Create output directory
	file(MAKE_DIRECTORY ${ABI_OUTPUT_DIR})

	#
	# abi-dump target: Generate ABI dumps for all libraries
	#
	# Individual library dump targets
	add_custom_target(abi-dump-wsutil
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:wsutil> > ${ABI_OUTPUT_DIR}/libwsutil.abi
		DEPENDS wsutil
		COMMENT "Generating ABI dump for libwsutil"
		VERBATIM
	)

	add_custom_target(abi-dump-wiretap
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:wiretap> > ${ABI_OUTPUT_DIR}/libwiretap.abi
		DEPENDS wiretap
		COMMENT "Generating ABI dump for libwiretap"
		VERBATIM
	)

	add_custom_target(abi-dump-epan
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:epan> > ${ABI_OUTPUT_DIR}/libwireshark.abi
		DEPENDS epan
		COMMENT "Generating ABI dump for libwireshark (epan)"
		VERBATIM
	)

	# Combined dump target
	add_custom_target(abi-dump
		DEPENDS abi-dump-wsutil abi-dump-wiretap abi-dump-epan
		COMMENT "ABI dumps generated in ${ABI_OUTPUT_DIR}/"
	)

	set_target_properties(abi-dump abi-dump-wsutil abi-dump-wiretap abi-dump-epan
		PROPERTIES
			FOLDER "Auxiliary/ABI"
			EXCLUDE_FROM_ALL True
			EXCLUDE_FROM_DEFAULT_BUILD True
	)

	#
	# abi-check target: Check libraries against baseline
	#
	if(EXISTS "${ABI_BASELINE_DIR}")
		message(STATUS "ABI baseline found: ${ABI_BASELINE_DIR}")

		# Individual library check targets
		add_custom_target(abi-check-wsutil
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwsutil.abi
				$<TARGET_FILE:wsutil>
			DEPENDS wsutil
			COMMENT "Checking ABI compatibility for libwsutil"
			VERBATIM
		)

		add_custom_target(abi-check-wiretap
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwiretap.abi
				$<TARGET_FILE:wiretap>
			DEPENDS wiretap
			COMMENT "Checking ABI compatibility for libwiretap"
			VERBATIM
		)

		add_custom_target(abi-check-epan
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwireshark.abi
				$<TARGET_FILE:epan>
			DEPENDS epan
			COMMENT "Checking ABI compatibility for libwireshark (epan)"
			VERBATIM
		)

		# Combined check target
		add_custom_target(abi-check
			DEPENDS abi-check-wsutil abi-check-wiretap abi-check-epan
			COMMENT "ABI compatibility check complete"
		)

		set_target_properties(abi-check abi-check-wsutil abi-check-wiretap abi-check-epan
			PROPERTIES
				FOLDER "Auxiliary/ABI"
				EXCLUDE_FROM_ALL True
				EXCLUDE_FROM_DEFAULT_BUILD True
		)
	else()
		message(STATUS "No ABI baseline for ${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}")
		message(STATUS "  Run 'ninja abi-dump' to generate baseline, then copy to:")
		message(STATUS "  ${CMAKE_SOURCE_DIR}/abi/${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}/")

		# Create a placeholder target that explains the situation
		add_custom_target(abi-check
			COMMAND ${CMAKE_COMMAND} -E echo "No ABI baseline found for version ${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}"
			COMMAND ${CMAKE_COMMAND} -E echo "Generate baseline with: ninja abi-dump"
			COMMAND ${CMAKE_COMMAND} -E echo "Then copy ${ABI_OUTPUT_DIR}/*.abi to ${ABI_BASELINE_DIR}/"
			COMMAND ${CMAKE_COMMAND} -E false
			COMMENT "ABI check failed - no baseline"
		)

		set_target_properties(abi-check
			PROPERTIES
				FOLDER "Auxiliary/ABI"
				EXCLUDE_FROM_ALL True
				EXCLUDE_FROM_DEFAULT_BUILD True
		)
	endif()
endif()
