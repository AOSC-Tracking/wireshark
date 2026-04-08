#
# - Find libsinsp and libscap
# Find libsinsp and libscap includes and libraries.
# Adapted from FindZSTD.cmake.
#
# This module will look for libsinsp and libscap using pkg-config. If that
# fails, it will search ${SINSP_INCLUDEDIR} and ${SINSP_HINTS}/include
# for the libsinsp and libscap include directory and ${SINSP_LIBDIR} and
# ${SINSP_HINTS}/lib for the libsinsp and libscap libraries.
#
# It will set the following variables:
#
#  SINSP_FOUND          - True if libsinsp found.
#  SINSP_INCLUDE_DIRS   - Where to find sinsp.h, scap.h, etc.
#  SINSP_LINK_LIBRARIES - List of libraries when using libsinsp.

# You must manually set the following variables:
#  FALCO_PLUGINS        - Paths to plugins built from https://github.com/falcosecurity/plugins/.
#  FALCO_PLUGIN_DLLS    - Paths to DLLs that plugins depend on.

# To do:
#  SINSP_DLL_DIR        - (Windows) Path to the libsinsp and libscap DLLs
#  SINSP_DLL            - (Windows) Name of the libsinsp and libscap DLLs

include( FindWSWinLibs )
FindWSWinLibs( "falcosecurity-libs-.*" SINSP_HINTS )

include(CMakeDependentOption)

if( NOT USE_REPOSITORY)
  find_package(PkgConfig)
  pkg_check_modules(SINSP libsinsp)
endif()

function(_sinsp_find_link_library _output_var)
  cmake_parse_arguments(SINSP_LIB "" "" "NAMES;DEBUG_NAMES;HINTS;DEBUG_HINTS;PATHS" ${ARGN})

  find_library(_sinsp_release_library NO_CACHE
    NAMES ${SINSP_LIB_NAMES}
    HINTS ${SINSP_LIB_HINTS}
    PATHS ${SINSP_LIB_PATHS}
  )

  if(_sinsp_release_library)
    set(_sinsp_link_libraries ${${_output_var}})
    if(WIN32)
      set(_sinsp_debug_names ${SINSP_LIB_DEBUG_NAMES})
      if(NOT _sinsp_debug_names)
        set(_sinsp_debug_names ${SINSP_LIB_NAMES})
      endif()

      set(_sinsp_debug_hints ${SINSP_LIB_DEBUG_HINTS})
      if(NOT _sinsp_debug_hints)
        set(_sinsp_debug_hints ${SINSP_LIB_HINTS})
      endif()

      find_library(_sinsp_debug_library NO_CACHE
        NAMES ${_sinsp_debug_names}
        HINTS ${_sinsp_debug_hints}
        PATHS ${SINSP_LIB_PATHS}
      )

      if(_sinsp_debug_library)
        list(APPEND _sinsp_link_libraries
          debug ${_sinsp_debug_library}
          optimized ${_sinsp_release_library}
        )
      else()
        list(APPEND _sinsp_link_libraries ${_sinsp_release_library})
      endif()

      unset(_sinsp_debug_names)
      unset(_sinsp_debug_hints)
      unset(_sinsp_debug_library)
    else()
      list(APPEND _sinsp_link_libraries ${_sinsp_release_library})
    endif()

    set(${_output_var} ${_sinsp_link_libraries} PARENT_SCOPE)
    unset(_sinsp_link_libraries)
    unset(_sinsp_release_library)
  endif()
endfunction()

# Include both legacy (#include <sinsp.h>) and current (#include <libsinsp/sinsp.h>) paths for now.
if(NOT SINSP_FOUND)
  # We're likely building on Windows since libsinsp and libscap ship with .pc modules.
  # We might want to dispense with this and use pkg_check_modules exclusively, but that
  # would require adding pkg-config to the Windows build and ensuring that the .pc files
  # we ship are discoverable and valid.
  find_path(_sinsp_include_dirs NO_CACHE
    NAMES libsinsp/sinsp.h
    HINTS "${SINSP_INCLUDEDIR}" "${SINSP_HINTS}/include"
    PATH_SUFFIXES falcosecurity
    /usr/include
    /usr/local/include
  )
  if(_sinsp_include_dirs)
    list(APPEND _sinsp_include_dirs ${_sinsp_include_dirs}/libsinsp)
  endif()

  find_path(_scap_include_dir NO_CACHE
    NAMES scap.h
    HINTS "${SINSP_INCLUDEDIR}" "${SINSP_HINTS}/include"
    PATH_SUFFIXES falcosecurity/libscap
    /usr/include
    /usr/local/include
  )
  if(_scap_include_dir)
    list(APPEND _sinsp_include_dirs ${_scap_include_dir})
  endif()
  unset(_scap_include_dir)

  _sinsp_find_link_library(_sinsp_link_libs
    NAMES sinsp
    HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
    DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
    PATHS /usr/lib /usr/local/lib
  )

  if (NOT SINSP_VERSION)
    find_file(_sinsp_pkgconfig NO_CACHE
      libsinsp.pc
      PATHS "${SINSP_LIBDIR}/pkgconfig" "${SINSP_HINTS}/lib/pkgconfig"
    )
    if (_sinsp_pkgconfig)
      file(READ ${_sinsp_pkgconfig} _sinsp_pkgconfig_contents)
      string(REGEX MATCH "Version: *([0-9.]+)" _ ${_sinsp_pkgconfig_contents})
      set(SINSP_VERSION ${CMAKE_MATCH_1})
      unset(_sinsp_pkgconfig_contents)
    endif()
    unset(_sinsp_pkgconfig)
  endif()

  set(_scap_libs
    scap
    scap_engine_nodriver
    scap_engine_noop
    scap_engine_savefile
    scap_engine_source_plugin
    scap_engine_test_input
    scap_error
    scap_event_schema
    scap_platform_util
  )

  foreach(_scap_lib ${_scap_libs})
    _sinsp_find_link_library(_sinsp_link_libs
      NAMES ${_scap_lib}
      HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
      DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
      PATHS /usr/lib /usr/local/lib
    )
  endforeach()

  unset(_scap_libs)
  unset(_scap_lib)

  find_path(_jsoncpp_include_dir NO_CACHE
    NAMES json/json.h
    HINTS "${SINSP_INCLUDEDIR}" "${SINSP_HINTS}/include"
    PATH_SUFFIXES falcosecurity jsoncpp
    PATHS
    /usr/include
    /usr/local/include
  )
  if (_jsoncpp_include_dir)
    list(APPEND _sinsp_include_dirs ${_jsoncpp_include_dir})
    unset(_jsoncpp_include_dir)
  endif()

  _sinsp_find_link_library(_sinsp_link_libs
    NAMES jsoncpp
    HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
    DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
    PATHS /usr/lib /usr/local/lib
  )

  _sinsp_find_link_library(_sinsp_link_libs
    NAMES re2
    HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
    DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
    PATHS /usr/lib /usr/local/lib
  )

  find_path(_tbb_include_dir NO_CACHE
    NAMES tbb/tbb.h
    HINTS "${SINSP_INCLUDEDIR}" "${SINSP_HINTS}/include"
    PATHS
    /usr/include
    /usr/local/include
  )
  if (_tbb_include_dir)
    list(APPEND _sinsp_include_dirs ${_tbb_include_dir})
    unset(_tbb_include_dir)
  endif()

  _sinsp_find_link_library(_sinsp_link_libs
    NAMES tbb tbb12
    DEBUG_NAMES tbb12_debug
    HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
    DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
    PATHS /usr/lib /usr/local/lib
  )

  # This is terrible, but libsinsp/libscap doesn't support dynamic linking on Windows (yet).
  find_path(_zlib_include_dir NO_CACHE
    NAMES zlib/zlib.h
    HINTS "${SINSP_INCLUDEDIR}" "${SINSP_HINTS}/include"
    PATHS
    /usr/include
    /usr/local/include
  )
  if (_zlib_include_dir)
    list(APPEND _sinsp_include_dirs ${_zlib_include_dir})
    unset(_zlib_include_dir)
  endif()

  _sinsp_find_link_library(_sinsp_link_libs
    NAMES zlibstatic
    DEBUG_NAMES zlibstaticd
    HINTS "${SINSP_LIBDIR}" "${SINSP_HINTS}/lib" "${SINSP_HINTS}/lib/falcosecurity"
    DEBUG_HINTS "${SINSP_HINTS}/debug/lib" "${SINSP_HINTS}/debug/lib/falcosecurity"
    PATHS /usr/lib /usr/local/lib
  )

  if(_sinsp_include_dirs AND _sinsp_link_libs)
    list(REMOVE_DUPLICATES _sinsp_include_dirs)
    set(SINSP_INCLUDE_DIRS ${_sinsp_include_dirs} CACHE PATH "Paths to libsinsp and libscap headers")
    # Use debug/optimized library pairs on Windows so multi-config generators
    # pick the correct Falco libraries without expanding semicolon lists inside
    # a generator expression.
    set(SINSP_LINK_LIBRARIES ${_sinsp_link_libs} CACHE PATH "Paths to libsinsp, libscap, etc.")
    set(SINSP_FOUND 1)
    unset(_sinsp_include_dirs)
    unset(_sinsp_link_libs)
  endif()

endif()

# As https://cmake.org/cmake/help/latest/command/link_directories.html
# says, "Prefer to pass full absolute paths to libraries where possible,
# since this ensures the correct library will always be linked," so use
# SINSP_LINK_LIBRARIES instead of SINSP_LIBRARIES
# XXX SINSP_VERSION will require peeking for a #define or something similar.
include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Sinsp
  REQUIRED_VARS
    SINSP_INCLUDE_DIRS
    SINSP_LINK_LIBRARIES
    VERSION_VAR SINSP_VERSION
)

if(SINSP_FOUND)
  if (SINSP_VERSION VERSION_EQUAL 0.0.0)
    # https://github.com/falcosecurity/libs/blob/master/README.md#versioning
    message(WARNING "libsinsp version is 0.0.0. If you built it outside of git, did you set FALCOSECURITY_LIBS_VERSION?")
  endif()

  string(REGEX MATCH "([0-9]+)\.([0-9]+)\.([0-9]+)" _ ${SINSP_VERSION})
  # Should we cache these?
  set(SINSP_VERSION_MAJOR ${CMAKE_MATCH_1})
  set(SINSP_VERSION_MINOR ${CMAKE_MATCH_2})
  set(SINSP_VERSION_MICRO ${CMAKE_MATCH_3})
#   if (WIN32)
#     set ( SINSP_DLL_DIR "${SINSP_HINTS}/bin"
#       CACHE PATH "Path to sinsp DLL"
#     )
#     file( GLOB _SINSP_dll RELATIVE "${SINSP_DLL_DIR}"
#       "${SINSP_DLL_DIR}/sinsp*.dll"
#     )
#     set ( SINSP_DLL ${_SINSP_dll}
#       # We're storing filenames only. Should we use STRING instead?
#       CACHE FILEPATH "sinsp DLL file name"
#     )
#     mark_as_advanced( SINSP_DLL_DIR SINSP_DLL )
#   endif()
else()
  set(SINSP_INCLUDE_DIRS)
  set(SINSP_LINK_LIBRARIES)
  set(SINSP_DEBUG_LINK_LIBRARIES)
  set(SINSP_VERSION)
  set(SINSP_VERSION_MAJOR)
  set(SINSP_VERSION_MINOR)
  set(SINSP_VERSION_MICRO)
endif()

mark_as_advanced(SINSP_INCLUDE_DIRS SINSP_LINK_LIBRARIES)

# Windows plugins

set(_falco_plugins)
if(WIN32 AND SINSP_FOUND AND NOT FALCO_PLUGINS)
  FindWSWinLibs( "falcosecurity-plugins-.*" _falco_plugin_dir)
  if(_falco_plugin_dir)
    file( GLOB _falco_plugins LIST_DIRECTORIES false "${_falco_plugin_dir}/*.dll" )
    unset(_falco_plugin_dir)
  endif()
endif()

# XXX It looks like we can either autodiscover this value or provide an option but not both.
if(_falco_plugins)
  set(FALCO_PLUGINS ${_falco_plugins} CACHE FILEPATH "Paths to Falco plugins. Semicolon-separated")
  unset(_falco_plugins)
else()
  cmake_dependent_option(FALCO_PLUGINS "Paths to Falco plugins. Semicolon-separated" "" "SINSP_FOUND" "")
endif()
