# make test
# ctest -C Release

########## Configure ##########

include(FindPython3)

if(Python3_FOUND)
    execute_process(
        COMMAND ${Python3_EXECUTABLE} "check_cryptography.py"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        OUTPUT_VARIABLE cryptography_output
        RESULT_VARIABLE cryptography_error)

    if(NOT cryptography_error)
        message(STATUS "Using python3-cryptography version ${cryptography_output}")
        option(STOP_SERVER "Stop HTTP server after tests" ON)
        option(LARGE_FILE_TESTS "Sign 2.6 GB and 4 GB PE files (slow, needs about 16 GB of disk space and a 64-bit build)" OFF)

        # Remove http proxy configuration that may change behavior
        unset(ENV{HTTP_PROXY})
        unset(ENV{http_proxy})

        set(TEST_DIR "${PROJECT_BINARY_DIR}/Testing")
        if(CMAKE_GENERATOR STREQUAL "Ninja Multi-Config")
            set(OSSLSIGNCODE "${PROJECT_BINARY_DIR}/${CMAKE_BUILD_TYPE}/osslsigncode")
        else(CMAKE_GENERATOR STREQUAL "Ninja Multi-Config")
            set(OSSLSIGNCODE "${PROJECT_BINARY_DIR}/osslsigncode")
        endif(CMAKE_GENERATOR STREQUAL "Ninja Multi-Config")
        set(EXEC "${TEST_DIR}/exec.py")
        set(FILES "${TEST_DIR}/files")
        set(CERTS "${TEST_DIR}/certs")
        set(CONF "${TEST_DIR}/conf")
        set(LOGS "${TEST_DIR}/logs")

        file(MAKE_DIRECTORY "${LOGS}")

        file(COPY
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/certs/ca-bundle.crt"
            DESTINATION "${CONF}")

        file(COPY
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/files"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/conf"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/client_http.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_certificates.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_large_pe.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_crafted_timestamps.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_pe_uefi.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_pe_checksum.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_attach.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_msi_tree.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_script_encoding.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/start_server.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/exec.py"
            DESTINATION "${TEST_DIR}/")

        if(UNIX)
            file(COPY
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/server_http.py"
                DESTINATION "${TEST_DIR}/")
            set(SERVER_HTTP "${TEST_DIR}/server_http.py")
            set(Python3w_EXECUTABLE ${Python3_EXECUTABLE})
        else(UNIX)
            file(COPY
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/server_http.pyw"
                DESTINATION "${TEST_DIR}/")
            set(SERVER_HTTP "${TEST_DIR}/server_http.pyw")
            get_filename_component(PYTHON_DIRECTORY ${Python3_EXECUTABLE} DIRECTORY)
            set(Python3w_EXECUTABLE "${PYTHON_DIRECTORY}/pythonw.exe")
        endif(UNIX)

        if(EXISTS "${LOGS}/url.log")
            # Stop HTTP server if running
            message(STATUS "Try to kill HTTP server")
            execute_process(
                COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/client_http.py"
                OUTPUT_VARIABLE client_output
                RESULT_VARIABLE client_result)
            if(NOT client_result)
                # Successfully closed
                message(STATUS "${client_output}")
            endif(NOT client_result)
        endif(EXISTS "${LOGS}/url.log")

    set(extensions_all "exe" "ex_" "msi" "256appx" "512appx" "cat" "ps1" "psc1" "mof" "js")
    set(extensions_nocat "exe" "ex_" "msi" "256appx" "512appx" "ps1" "psc1" "mof" "js")
    set(extensions_nocatappx "exe" "ex_" "msi" "ps1" "psc1" "mof" "js")
    set(formats "pem" "der")

    else(NOT cryptography_error)
        message(STATUS "CTest skips tests: ${cryptography_output}")
    endif(NOT cryptography_error)

else(Python3_FOUND)
    message(STATUS "CTest skips tests: Python3 not found")
endif(Python3_FOUND)


########## Testing ##########

enable_testing()

### osslsigncode version ###
if(Python3_FOUND AND NOT cryptography_error)

### Start ###
    add_test(NAME "version"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE}
        "--version")

    add_test(NAME "start_server"
        COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/start_server.py"
        "--exe" ${Python3w_EXECUTABLE}
        "--script" ${SERVER_HTTP})
    set_tests_properties("start_server" PROPERTIES
        TIMEOUT 60)
    set(ALL_TESTS "version" "start_server")

### Sign ###

    # Sign with PKCS#12 container with private key and certificate encryption algorithm
    # Signing time: May  1 00:00:00 2019 GMT (1556668800)
    foreach(ext ${extensions_all})
        add_test(NAME "signed_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-pkcs12" "${CERTS}/cert.p12"
            "-readpass" "${CERTS}/password.txt"
            "-ac" "${CERTS}/CAcross.pem"
            "-time" "1556668800"
            "-add-msi-dse"
            "-comm"
            "-ph"
            "-jp" "low"
            "-h" "sha512" "-i" "https://www.osslsigncode.com/"
            "-n" "osslsigncode"
            "-in" "${FILES}/unsigned.${ext}"
            "-out" "${FILES}/signed.${ext}")
        set_tests_properties("signed_${ext}" PROPERTIES
            DEPENDS "start_server")
        list(APPEND ALL_TESTS "signed_${ext}")
    endforeach(ext ${extensions_all})

    # Sign with revoked certificate
    foreach(ext ${extensions_all})
        add_test(NAME "revoked_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-certs" "${CERTS}/revoked.pem"
            "-key" "${CERTS}/keyp.pem"
            "-readpass" "${CERTS}/password.txt"
            "-ac" "${CERTS}/CAcross.pem"
            "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
            "-add-msi-dse"
            "-comm"
            "-ph"
            "-jp" "low"
            "-h" "sha512" "-i" "https://www.osslsigncode.com/"
            "-n" "osslsigncode"
            "-in" "${FILES}/unsigned.${ext}"
            "-out" "${FILES}/revoked.${ext}")
        set_tests_properties("revoked_${ext}" PROPERTIES
            DEPENDS "start_server")
        list(APPEND ALL_TESTS "revoked_${ext}")
    endforeach(ext ${extensions_all})

    # Remove signature
    # Unsupported command for CAT files
    foreach(ext ${extensions_nocat})
        add_test(NAME "removed_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "remove-signature"
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/removed.${ext}")
        set_tests_properties("removed_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "removed_${ext}")
    endforeach(ext ${extensions_nocat})

    # Extract PKCS#7 signature in PEM format
    foreach(ext ${extensions_all})
        add_test(NAME "extract_pem_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-signature"
            "-pem" # PEM format
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/${ext}.pem")
        set_tests_properties("extract_pem_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "extract_pem_${ext}")
    endforeach(ext ${extensions_all})

    # Extract PKCS#7 signature in default DER format
    foreach(ext ${extensions_all})
        add_test(NAME "extract_der_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-signature"
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/${ext}.der")
        set_tests_properties("extract_der_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "extract_der_${ext}")
    endforeach(ext ${extensions_all})

    # Attach a nested signature in PEM or DER format
    # Unsupported command for CAT files
    foreach(ext ${extensions_nocat})
        foreach(format ${formats})
            add_test(NAME "attached_${format}_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
                "-add-msi-dse"
                "-h" "sha512"
                "-nest"
                "-sigin" "${FILES}/${ext}.${format}"
                "-in" "${FILES}/signed.${ext}"
                "-out" "${FILES}/attached_${format}.${ext}")
            set_tests_properties("attached_${format}_${ext}" PROPERTIES
                DEPENDS "signed_${ext};extract_pem_${ext};extract_der_${ext}")
            list(APPEND ALL_TESTS "attached_${format}_${ext}")
        endforeach(format ${formats})
    endforeach(ext ${extensions_nocat})

    # Attach a nested signature of another file
    # The primary signature still matches, the nested one must not be accepted
    # Unsupported nesting for APPX files
    set(mismatches "exe:ex_" "ex_:exe" "ps1:js" "psc1:ps1" "mof:js" "js:ps1")
    foreach(mismatch ${mismatches})
        string(REPLACE ":" ";" pair ${mismatch})
        list(GET pair 0 ext)
        list(GET pair 1 sigext)
        add_test(NAME "attached_mismatch_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
            "-nest"
            "-sigin" "${FILES}/${sigext}.der"
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/attached_mismatch.${ext}")
        set_tests_properties("attached_mismatch_${ext}" PROPERTIES
            DEPENDS "signed_${ext};extract_der_${sigext}"
            PASS_REGULAR_EXPRESSION "Signature mismatch")
        list(APPEND ALL_TESTS "attached_mismatch_${ext}")
    endforeach(mismatch ${mismatches})

    # Add an unauthenticated blob to a previously-signed file
    foreach(ext ${extensions_all})
        add_test(NAME "added_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "add"
            "-addUnauthenticatedBlob"
            "-blobFile" "${FILES}/unsigned.exe"
            "-add-msi-dse" "-h" "sha512"
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/added.${ext}")
        set_tests_properties("added_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "added_${ext}")
    endforeach(ext ${extensions_all})

    # Add the new nested signature instead of replacing the first one
    # APPX files do not support nesting (multiple signature)
    foreach(ext ${extensions_all})
        add_test(NAME "nested_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-nest"
            "-certs" "${CERTS}/cert.pem"
            "-key" "${CERTS}/key.der"
            "-pass" "passme"
            "-ac" "${CERTS}/CAcross.pem"
            "-time" "1556755200" # Signing time: May  2 00:00:00 2019 GMT
            "-add-msi-dse"
            "-comm"
            "-ph"
            "-jp" "low"
            "-h" "sha512"
            "-i" "https://www.osslsigncode.com/"
            "-n" "osslsigncode"
            "-in" "${FILES}/signed.${ext}"
            "-out" "${FILES}/nested.${ext}")
        set_tests_properties("nested_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "nested_${ext}")
    endforeach(ext ${extensions_all})


### PE checksum ###

    # The CheckSum field of a signed PE file is compared with an independent
    # computation, and verify must not report an invalid checksum.
    # Signing pads the file to 8 bytes, so the signed files have even lengths;
    # the overlay sizes vary the padding and the fill bytes vary the contents.
    # An "odd" case moves the PE header to an odd offset, so the CheckSum field
    # spans three 16-bit words of the file.
    set(checksum_cases "1_255" "3_0" "65537_255" "300001_127" "1_255_odd" "2_0_odd")
    foreach(case ${checksum_cases})
        string(REPLACE "_" ";" case_args ${case})
        list(GET case_args 0 case_size)
        list(GET case_args 1 case_fill)
        set(case_odd "")
        if(case MATCHES "_odd$")
            set(case_odd "odd")
        endif()
        add_test(NAME "checksum_${case}_create"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_pe_checksum.py"
            "make" "${FILES}/unsigned.exe" "${FILES}/checksum_${case}.exe"
            ${case_size} ${case_fill} ${case_odd})
        add_test(NAME "checksum_${case}_sign"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-pkcs12" "${CERTS}/cert.p12"
            "-readpass" "${CERTS}/password.txt"
            "-in" "${FILES}/checksum_${case}.exe"
            "-out" "${FILES}/checksum_${case}_signed.exe")
        add_test(NAME "checksum_${case}_check"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_pe_checksum.py"
            "check" "${FILES}/checksum_${case}_signed.exe")
        set_tests_properties("checksum_${case}_create" PROPERTIES
            DEPENDS "start_server")
        set_tests_properties("checksum_${case}_sign" PROPERTIES
            DEPENDS "checksum_${case}_create")
        set_tests_properties("checksum_${case}_check" PROPERTIES
            DEPENDS "checksum_${case}_sign")
        # verify only warns on a checksum mismatch, so match its output
        add_test(NAME "checksum_${case}_verify"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-in" "${FILES}/checksum_${case}_signed.exe")
        set_tests_properties("checksum_${case}_verify" PROPERTIES
            DEPENDS "checksum_${case}_sign"
            FAIL_REGULAR_EXPRESSION "invalid PE checksum")
        list(APPEND ALL_TESTS "checksum_${case}_create" "checksum_${case}_sign"
            "checksum_${case}_check" "checksum_${case}_verify")
        set(OUTPUT_FILES ${OUTPUT_FILES}
            "${FILES}/checksum_${case}.exe" "${FILES}/checksum_${case}_signed.exe")
    endforeach(case ${checksum_cases})


### PE UEFI hashing ###

    add_test(NAME "pe_uefi_digest"
        COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_pe_uefi.py"
        ${OSSLSIGNCODE} "${FILES}/unsigned.exe" "${CERTS}")
    set_tests_properties("pe_uefi_digest" PROPERTIES DEPENDS "start_server")
    list(APPEND ALL_TESTS "pe_uefi_digest")


### Script encodings ###

    add_test(NAME "script_encoding"
        COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_script_encoding.py"
        ${OSSLSIGNCODE} "${CERTS}")
    set_tests_properties("script_encoding" PROPERTIES DEPENDS "start_server")
    list(APPEND ALL_TESTS "script_encoding")


### MSI storages ###

    # Signing and removing the signature must keep the storages of an MSI file,
    # as checked by an independent parser, and osslsigncode must be able to
    # open the results again. The "nested" tree has nested and empty storages,
    # the "no_streams" tree has no streams, so the mini stream is empty
    # after removing the signature, and after signing again with additional
    # certificates, which make the signature exceed the 4 KiB mini stream
    # cutoff. The invalid "duplicate_signature" tree has two DigitalSignature
    # streams, which must not be kept when signing or removing the signature.
    # The "zero_links" case exercises FAT and MiniFAT links to sector 0.
    foreach(tree IN ITEMS "nested" "no_streams" "duplicate_signature" "zero_links")
        set(tree_file "${FILES}/tree_${tree}")
        add_test(NAME "msi_tree_${tree}_create"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_msi_tree.py"
            "make" "${tree_file}.msi" ${tree})
        add_test(NAME "msi_tree_${tree}_sign"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-pkcs12" "${CERTS}/cert.p12"
            "-readpass" "${CERTS}/password.txt"
            "-add-msi-dse"
            "-in" "${tree_file}.msi"
            "-out" "${tree_file}_signed.msi")
        add_test(NAME "msi_tree_${tree}_check_signed"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_msi_tree.py"
            "check" "${tree_file}_signed.msi" ${tree})
        add_test(NAME "msi_tree_${tree}_verify"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-in" "${tree_file}_signed.msi")
        add_test(NAME "msi_tree_${tree}_remove"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "remove-signature"
            "-in" "${tree_file}_signed.msi"
            "-out" "${tree_file}_removed.msi")
        add_test(NAME "msi_tree_${tree}_check_removed"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_msi_tree.py"
            "check" "${tree_file}_removed.msi" ${tree})
        add_test(NAME "msi_tree_${tree}_resign"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
            "-pkcs12" "${CERTS}/cert.p12"
            "-readpass" "${CERTS}/password.txt"
            "-ac" "${CERTS}/tsa-chain.pem"
            "-in" "${tree_file}_removed.msi"
            "-out" "${tree_file}_resigned.msi")
        add_test(NAME "msi_tree_${tree}_check_resigned"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_msi_tree.py"
            "check" "${tree_file}_resigned.msi" ${tree})
        add_test(NAME "msi_tree_${tree}_verify_resigned"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-in" "${tree_file}_resigned.msi")
        set_tests_properties("msi_tree_${tree}_create" PROPERTIES
            DEPENDS "start_server")
        set_tests_properties("msi_tree_${tree}_sign" PROPERTIES
            DEPENDS "msi_tree_${tree}_create")
        set_tests_properties("msi_tree_${tree}_check_signed" "msi_tree_${tree}_verify"
            "msi_tree_${tree}_remove" PROPERTIES
            DEPENDS "msi_tree_${tree}_sign")
        set_tests_properties("msi_tree_${tree}_check_removed" "msi_tree_${tree}_resign"
            PROPERTIES
            DEPENDS "msi_tree_${tree}_remove")
        set_tests_properties("msi_tree_${tree}_check_resigned"
            "msi_tree_${tree}_verify_resigned" PROPERTIES
            DEPENDS "msi_tree_${tree}_resign")
        if(tree STREQUAL "no_streams")
            # make sure that the case of an empty mini stream is still tested
            set_tests_properties("msi_tree_${tree}_check_removed"
                "msi_tree_${tree}_check_resigned" PROPERTIES
                PASS_REGULAR_EXPRESSION "mini stream empty")
        endif(tree STREQUAL "no_streams")
        list(APPEND ALL_TESTS "msi_tree_${tree}_create" "msi_tree_${tree}_sign"
            "msi_tree_${tree}_check_signed" "msi_tree_${tree}_verify"
            "msi_tree_${tree}_remove" "msi_tree_${tree}_check_removed"
            "msi_tree_${tree}_resign" "msi_tree_${tree}_check_resigned"
            "msi_tree_${tree}_verify_resigned")
        set(OUTPUT_FILES ${OUTPUT_FILES} "${tree_file}.msi" "${tree_file}_signed.msi"
            "${tree_file}_removed.msi" "${tree_file}_resigned.msi")
    endforeach()


### Verify signature ###

    # Verify PE/MSI/CAB files signed in the catalog file
    # CAT and APPX files do not support detached PKCS#7 signature
    foreach(ext ${extensions_nocatappx})
        add_test(NAME "verify_catalog_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-catalog" "${FILES}/signed.cat" # catalog file
            "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
            "-require-leaf-hash" "FILE ${CERTS}/leafhash.txt"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-in" "${FILES}/unsigned.${ext}")
        set_tests_properties("verify_catalog_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "verify_catalog_${ext}")
    endforeach(ext ${extensions_nocatappx})

    # Verify signature
    set(files "signed" "nested" "added" "revoked")
    foreach(file ${files})
        foreach(ext ${extensions_all})
            add_test(NAME "verify_${file}_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-CRLfile" "${CERTS}/CACertCRL.pem"
                "-in" "${FILES}/${file}.${ext}")
            set_tests_properties("verify_${file}_${ext}" PROPERTIES
                DEPENDS "${file}_${ext}")
            list(APPEND ALL_TESTS "verify_${file}_${ext}")
        endforeach(ext ${extensions_all})
    endforeach(file ${files})

    # "revoked" tests are expected to fail
    set(files "revoked")
    foreach(file ${files})
        foreach(ext ${extensions_all})
            set_tests_properties("verify_${file}_${ext}" PROPERTIES
                WILL_FAIL TRUE)
        endforeach(ext ${extensions_all})
    endforeach(file ${files})

    # Verify certificate chain with full CRL coverage
    foreach(ext ${extensions_all})
        add_test(NAME "verify_crl_chain_valid_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-time" "1567296000"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CAChainCRL.pem"
            "-ignore-cdp"
            "-in" "${FILES}/signed.${ext}")
        set_tests_properties("verify_crl_chain_valid_${ext}" PROPERTIES
            DEPENDS "signed_${ext}")
        list(APPEND ALL_TESTS "verify_crl_chain_valid_${ext}")

        # Verify with revoked leaf certificate
        add_test(NAME "verify_crl_chain_revoked_leaf_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-time" "1567296000"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CAChainCRL.pem"
            "-ignore-cdp"
            "-in" "${FILES}/revoked.${ext}")
        set_tests_properties("verify_crl_chain_revoked_leaf_${ext}" PROPERTIES
            DEPENDS "revoked_${ext}"
            WILL_FAIL TRUE)
        list(APPEND ALL_TESTS "verify_crl_chain_revoked_leaf_${ext}")

        # Verify with revoked intermediate CA and non-revoked leaf certificate
        add_test(NAME "verify_crl_chain_revoked_intermediate_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-time" "1567296000"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CAChainRevokedCRL.pem"
            "-ignore-cdp"
            "-in" "${FILES}/signed.${ext}")
        set_tests_properties("verify_crl_chain_revoked_intermediate_${ext}" PROPERTIES
            DEPENDS "signed_${ext}"
            WILL_FAIL TRUE)
        list(APPEND ALL_TESTS "verify_crl_chain_revoked_intermediate_${ext}")

        # Verify a chain with no CRL for the intermediate CA: the signature is
        # accepted, but the unchecked CA revocation status must be reported
        add_test(NAME "verify_crl_chain_missing_ca_crl_${ext}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-time" "1567296000"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-ignore-cdp"
            "-in" "${FILES}/signed.${ext}")
        set_tests_properties("verify_crl_chain_missing_ca_crl_${ext}" PROPERTIES
            DEPENDS "signed_${ext}"
            PASS_REGULAR_EXPRESSION "CA certificate revocation status not checked"
            FAIL_REGULAR_EXPRESSION "Signature verification: failed")
        list(APPEND ALL_TESTS "verify_crl_chain_missing_ca_crl_${ext}")
    endforeach(ext ${extensions_all})

    # Verify removed signature
    # "removed" tests are expected to fail
    # "remove-signature" command is unsupported for CAT files
    set(files "removed")
    foreach(file ${files})
        foreach(ext ${extensions_nocat})
            add_test(NAME "verify_${file}_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-CRLfile" "${CERTS}/CACertCRL.pem"
                "-in" "${FILES}/${file}.${ext}")
            set_tests_properties("verify_${file}_${ext}" PROPERTIES
                DEPENDS "${file}_${ext}"
                WILL_FAIL TRUE)
            list(APPEND ALL_TESTS "verify_${file}_${ext}")
        endforeach(ext ${extensions_nocat})
    endforeach(file ${files})

    # Verify attached signature
    # "attach-signature" command is unsupported for CAT files
    set(files "attached_pem" "attached_der")
    foreach(file ${files})
        foreach(ext ${extensions_nocat})
            add_test(NAME "verify_${file}_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-CRLfile" "${CERTS}/CACertCRL.pem"
                "-in" "${FILES}/${file}.${ext}")
            set_tests_properties("verify_${file}_${ext}" PROPERTIES
                DEPENDS "${file}_${ext}")
            list(APPEND ALL_TESTS "verify_${file}_${ext}")
        endforeach(ext ${extensions_nocat})
    endforeach(file ${files})


### Extract a data content to be signed ###

    # Unsupported command "extract-data" for CAT files
    foreach(ext ${extensions_nocat})
        # Extract PKCS#7 with data content, output in PEM format
        add_test(NAME "data_${ext}_pem"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-data"
            "-ph"
            "-h" "sha384"
            "-add-msi-dse"
            "-pem" # PEM format
            "-in" "${FILES}/unsigned.${ext}"
            "-out" "${FILES}/data_${ext}.pem")

        # Extract PKCS#7 with data content, output in default DER format
        add_test(NAME "data_${ext}_der"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-data"
            "-ph"
            "-h" "sha384"
            "-add-msi-dse"
            "-in" "${FILES}/unsigned.${ext}"
            "-out" "${FILES}/data_${ext}.der")

        foreach(data_format ${formats})
            set_tests_properties("data_${ext}_${data_format}" PROPERTIES
                DEPENDS "start_server")
            list(APPEND ALL_TESTS "data_${ext}_${data_format}")
        endforeach(data_format ${formats})

        # Sign a data content, output in DER format
        foreach(data_format ${formats})
            add_test(NAME "signed_data_${ext}_${data_format}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
                "-pkcs12" "${CERTS}/cert.p12"
                "-readpass" "${CERTS}/password.txt"
                "-ac" "${CERTS}/CAcross.pem"
                "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
                "-add-msi-dse"
                "-comm"
                "-ph"
                "-jp" "low"
                "-h" "sha384"
                "-i" "https://www.osslsigncode.com/"
                "-n" "osslsigncode"
                "-in" "${FILES}/data_${ext}.${data_format}"
                "-out" "${FILES}/signed_data_${ext}_${data_format}.der")
            set_tests_properties("signed_data_${ext}_${data_format}" PROPERTIES
                DEPENDS "data_${ext}_pem;data_${ext}_der")
            list(APPEND ALL_TESTS "signed_data_${ext}_${data_format}")
        endforeach(data_format ${formats})

        # Sign a data content, output in PEM format
        foreach(data_format ${formats})
            add_test(NAME "signed_data_pem_${ext}_${data_format}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
                "-pkcs12" "${CERTS}/cert.p12"
                "-readpass" "${CERTS}/password.txt"
                "-ac" "${CERTS}/CAcross.pem"
                "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
                "-add-msi-dse"
                "-comm"
                "-ph"
                "-jp" "low"
                "-h" "sha384"
                "-i" "https://www.osslsigncode.com/"
                "-n" "osslsigncode"
                "-pem" # PEM format
                "-in" "${FILES}/data_${ext}.${data_format}"
                "-out" "${FILES}/signed_data_${ext}_${data_format}.pem")
            set_tests_properties("signed_data_pem_${ext}_${data_format}" PROPERTIES
                DEPENDS "data_${ext}_${data_format}")
            list(APPEND ALL_TESTS "signed_data_pem_${ext}_${data_format}")
       endforeach(data_format ${formats})

        # Attach signature in PEM or DER format
        foreach(data_format ${formats})
            foreach(format ${formats})
                add_test(NAME "attached_data_${ext}_${data_format}_${format}"
                    COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
                    "-add-msi-dse"
                    "-h" "sha384"
                    "-sigin" "${FILES}/signed_data_${ext}_${data_format}.${format}"
                    "-in" "${FILES}/unsigned.${ext}"
                    "-out" "${FILES}/attached_data_${data_format}_${format}.${ext}")
                set_tests_properties("attached_data_${ext}_${data_format}_${format}" PROPERTIES
                    DEPENDS "signed_data_${ext}_${data_format};signed_data_pem_${ext}_${data_format}")
                list(APPEND ALL_TESTS "attached_data_${ext}_${data_format}_${format}")
            endforeach(format ${formats})
        endforeach(data_format ${formats})
    endforeach(ext ${extensions_nocat})

### Attach a signature without reading back the output file ###

    # The signature must not contain page hashes
    add_test(NAME "data_nopagehash_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-data"
        "-h" "sha256"
        "-in" "${FILES}/unsigned.exe"
        "-out" "${FILES}/data_nopagehash_exe.der")
    add_test(NAME "signed_data_nopagehash_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
        "-pkcs12" "${CERTS}/cert.p12"
        "-readpass" "${CERTS}/password.txt"
        "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
        "-h" "sha256"
        "-in" "${FILES}/data_nopagehash_exe.der"
        "-out" "${FILES}/signed_data_nopagehash_exe.der")
    set_tests_properties("signed_data_nopagehash_exe" PROPERTIES
        DEPENDS "start_server;data_nopagehash_exe")
    add_test(NAME "attached_skip_verify_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
        "-skip-verify"
        "-sigin" "${FILES}/signed_data_nopagehash_exe.der"
        "-in" "${FILES}/unsigned.exe"
        "-out" "${FILES}/attached_skip_verify.exe")
    # check_attached_data() prints the number of verified signatures
    set_tests_properties("attached_skip_verify_exe" PROPERTIES
        DEPENDS "signed_data_nopagehash_exe"
        FAIL_REGULAR_EXPRESSION "Number of verified signatures")
    add_test(NAME "verify_attached_skip_verify_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
        "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
        "-CAfile" "${CERTS}/CACert.pem"
        "-CRLfile" "${CERTS}/CACertCRL.pem"
        "-in" "${FILES}/attached_skip_verify.exe")
    set_tests_properties("verify_attached_skip_verify_exe" PROPERTIES
        DEPENDS "attached_skip_verify_exe")

    # With page hashes, the output file is still read back
    add_test(NAME "attached_skip_verify_pagehash_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
        "-skip-verify"
        "-sigin" "${FILES}/exe.der"
        "-in" "${FILES}/unsigned.exe"
        "-out" "${FILES}/attached_skip_verify_pagehash.exe")
    # PASS_REGULAR_EXPRESSION ignores the exit code, so also match the success message
    set_tests_properties("attached_skip_verify_pagehash_exe" PROPERTIES
        DEPENDS "extract_der_exe"
        PASS_REGULAR_EXPRESSION "Number of verified signatures: 1[\r\n]+Signature successfully attached")

    # With -nest, the current signature is checked on the output file
    add_test(NAME "attached_skip_verify_nest_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
        "-nest"
        "-skip-verify"
        "-sigin" "${FILES}/signed_data_nopagehash_exe.der"
        "-in" "${FILES}/signed.exe"
        "-out" "${FILES}/attached_skip_verify_nest.exe")
    set_tests_properties("attached_skip_verify_nest_exe" PROPERTIES
        DEPENDS "signed_exe;signed_data_nopagehash_exe"
        PASS_REGULAR_EXPRESSION "Number of verified signatures: 2[\r\n]+Signature successfully attached")

    # The nested signatures of the attached signature are checked on the output file
    add_test(NAME "nested_skip_verify_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
        "-nest"
        "-pkcs12" "${CERTS}/cert.p12"
        "-readpass" "${CERTS}/password.txt"
        "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
        "-h" "sha512"
        "-in" "${FILES}/attached_skip_verify.exe"
        "-out" "${FILES}/nested_skip_verify.exe")
    add_test(NAME "extract_nested_skip_verify_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "extract-signature"
        "-in" "${FILES}/nested_skip_verify.exe"
        "-out" "${FILES}/nested_skip_verify.der")
    add_test(NAME "attached_skip_verify_nested_sigin_exe"
        COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "attach-signature"
        "-skip-verify"
        "-sigin" "${FILES}/nested_skip_verify.der"
        "-in" "${FILES}/unsigned.exe"
        "-out" "${FILES}/attached_skip_verify_nested_sigin.exe")
    set_tests_properties("nested_skip_verify_exe" PROPERTIES
        DEPENDS "attached_skip_verify_exe")
    set_tests_properties("extract_nested_skip_verify_exe" PROPERTIES
        DEPENDS "nested_skip_verify_exe")
    set_tests_properties("attached_skip_verify_nested_sigin_exe" PROPERTIES
        DEPENDS "extract_nested_skip_verify_exe"
        PASS_REGULAR_EXPRESSION "Number of verified signatures: 2[\r\n]+Signature successfully attached")

    list(APPEND ALL_TESTS "data_nopagehash_exe" "signed_data_nopagehash_exe"
        "attached_skip_verify_exe" "verify_attached_skip_verify_exe"
        "attached_skip_verify_pagehash_exe"
        "attached_skip_verify_nest_exe" "nested_skip_verify_exe"
        "extract_nested_skip_verify_exe" "attached_skip_verify_nested_sigin_exe")

    # Exit status, messages and output file of attach-signature on PE files
    foreach(scenario "sha384_skip_verify" "mismatch" "nosigner" "write_failure")
        add_test(NAME "attach_${scenario}_exe"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_attach.py" "${scenario}"
            ${OSSLSIGNCODE} "${FILES}" "${CERTS}")
        set_tests_properties("attach_${scenario}_exe" PROPERTIES
            DEPENDS "start_server" SKIP_RETURN_CODE 77)
        list(APPEND ALL_TESTS "attach_${scenario}_exe")
    endforeach(scenario "sha384_skip_verify" "mismatch" "nosigner" "write_failure")


### Large PE files ###
    # Page hash buffer was sized from the file size, so a large file failed even when
    # most of it is an overlay, and was limited to 16 MB for large sections.
    if(LARGE_FILE_TESTS)
        # "wrap" has a section of 0xFFFFF200 bytes: the page offset overflowed 32 bits
        foreach(kind "section" "overlay" "wrap")
            set(large_size 2600000000)
            set(overlay_arg "")
            if(kind STREQUAL "overlay")
                set(overlay_arg "overlay")
            elseif(kind STREQUAL "wrap")
                set(large_size 4294964224)
            endif(kind STREQUAL "overlay")
            add_test(NAME "large_${kind}_create"
                COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/make_large_pe.py"
                "${FILES}/large_${kind}.exe" ${large_size} ${overlay_arg})
            add_test(NAME "large_${kind}_sign"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
                "-pkcs12" "${CERTS}/cert.p12"
                "-readpass" "${CERTS}/password.txt"
                "-ph" "-h" "sha256"
                "-in" "${FILES}/large_${kind}.exe"
                "-out" "${FILES}/large_${kind}_signed.exe")
            set_tests_properties("large_${kind}_create" PROPERTIES
                DEPENDS "start_server" TIMEOUT 300)
            set_tests_properties("large_${kind}_sign" PROPERTIES
                DEPENDS "large_${kind}_create" TIMEOUT 900)
            if(kind STREQUAL "wrap")
                set_tests_properties("large_${kind}_sign" PROPERTIES
                    PASS_REGULAR_EXPRESSION "The signed file would be larger than 4 GB")
            endif(kind STREQUAL "wrap")
            list(APPEND ALL_TESTS "large_${kind}_create" "large_${kind}_sign")
            # Signing the "wrap" file must fail because the output would exceed 4 GB
            if(NOT kind STREQUAL "wrap")
                add_test(NAME "large_${kind}_verify"
                    COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                    "-CAfile" "${CERTS}/CACert.pem"
                    "-ignore-timestamp"
                    "-in" "${FILES}/large_${kind}_signed.exe")
                set_tests_properties("large_${kind}_verify" PROPERTIES
                    DEPENDS "large_${kind}_sign" TIMEOUT 900)
                list(APPEND ALL_TESTS "large_${kind}_verify")
            endif(NOT kind STREQUAL "wrap")
            if(kind STREQUAL "wrap")
                # The attached Certificate Table takes the output file over 4 GB
                add_test(NAME "large_${kind}_attach"
                    COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/check_attach.py" "size_limit"
                    ${OSSLSIGNCODE} "${FILES}" "${CERTS}")
                set_tests_properties("large_${kind}_attach" PROPERTIES
                    DEPENDS "large_${kind}_create" TIMEOUT 900)
                list(APPEND ALL_TESTS "large_${kind}_attach")
            endif(kind STREQUAL "wrap")
            set(OUTPUT_FILES ${OUTPUT_FILES}
                "${FILES}/large_${kind}.exe" "${FILES}/large_${kind}_signed.exe")
        endforeach(kind "section" "overlay" "wrap")
    endif(LARGE_FILE_TESTS)

    if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0.0" OR CURL_FOUND)

### Sign with Time-Stamp Authority ###

        # Sign with the RFC3161 Time-Stamp Authority
        set(pem_certs "cert" "expired" "revoked")
        foreach(ext ${extensions_all})
            foreach(cert ${pem_certs})
                add_test(NAME "sign_ts_${cert}_${ext}"
                    COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "sign"
                    "-certs" "${CERTS}/${cert}.pem"
                    "-key" "${CERTS}/key.pem"
                    "-ac" "${CERTS}/CAcross.pem"
                    "-comm"
                    "-ph"
                    "-jp" "low"
                    "-h" "sha384"
                    "-i" "https://www.osslsigncode.com/"
                    "-n" "osslsigncode"
                    "-time" "1556668800" # Signing time: May  1 00:00:00 2019 GMT
                    "-ts" "FILE ${LOGS}/url.log"
                    "-in" "${FILES}/unsigned.${ext}"
                    "-out" "${FILES}/ts_${cert}.${ext}")
                set_tests_properties("sign_ts_${cert}_${ext}" PROPERTIES
                    ENVIRONMENT "HTTP_PROXY=;http_proxy="
                    DEPENDS "start_server"
                    RESOURCE_LOCK "tsa") # The test TSA shares request files
                list(APPEND ALL_TESTS "sign_ts_${cert}_${ext}")
            endforeach(cert ${pem_certs})
        endforeach(ext ${extensions_all})


### Verify Time-Stamp Authority ###

        # Signature verification time: Sep  1 00:00:00 2019 GMT
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_cert_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/TSACA.pem"
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_cert_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}")
            list(APPEND ALL_TESTS "verify_ts_cert_${ext}")
        endforeach(ext ${extensions_all})

        # Verify with untrusted Time-Stamp Authority
        # This test is expected to fail
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_untrusted_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep 1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/CACert.pem" # Use an unrelated CA to make TSA verification fail
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_untrusted_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}"
                WILL_FAIL TRUE)
            list(APPEND ALL_TESTS "verify_ts_untrusted_${ext}")
        endforeach(ext ${extensions_all})

        # Verify with untrusted Time-Stamp Authority and ignored timestamp
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_untrusted_ignore_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep 1 00:00:00 2019 GMT
                "-ignore-timestamp"
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/CACert.pem" # Use an unrelated CA to make TSA verification fail
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_untrusted_ignore_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}")
            list(APPEND ALL_TESTS "verify_ts_untrusted_ignore_${ext}")
        endforeach(ext ${extensions_all})

        # Signature verification time: Jan  1 00:00:00 2035 GMT
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_future_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "2051222400" # Signature verification time: Jan  1 00:00:00 2035 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/TSACA.pem"
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_future_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}")
            list(APPEND ALL_TESTS "verify_ts_future_${ext}")
        endforeach(ext ${extensions_all})

        # Verify with ignored timestamp
        # This tests are expected to fail
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_ignore_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "2051222400" # Signature verification time: Jan  1 00:00:00 2035 GMT
                "-ignore-timestamp"
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/TSACA.pem"
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_ignore_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}"
                WILL_FAIL TRUE)
            list(APPEND ALL_TESTS "verify_ts_ignore_${ext}")
        endforeach(ext ${extensions_all})


### Verify CRL Distribution Points ###

        # Verify file signed with X509v3 CRL Distribution Points extension
        # Signature verification time: Sep  1 00:00:00 2019 GMT
        # Check X509v3 CRL Distribution Points extension, don't use "-CRLfile" and "-TSA-CRLfile" options
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_cert_crldp_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/TSACA.pem"
                "-in" "${FILES}/ts_cert.${ext}")
            set_tests_properties("verify_ts_cert_crldp_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_cert_${ext}")
            list(APPEND ALL_TESTS "verify_ts_cert_crldp_${ext}")
        endforeach(ext ${extensions_all})

        # Verify with expired or revoked certificate, ignore X509v3 CRL Distribution Points extension
        # This tests are expected to fail
        set(failed_certs "expired" "revoked")
        foreach(ext ${extensions_all})
            foreach(cert ${failed_certs})
                add_test(NAME "verify_ts_${cert}_${ext}"
                    COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                    "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                    "-CAfile" "${CERTS}/CACert.pem"
                    "-CRLfile" "${CERTS}/CACertCRL.pem"
                    "-ignore-cdp"
                    "-TSA-CAfile" "${CERTS}/TSACA.pem"
                    "-in" "${FILES}/ts_${cert}.${ext}")
                set_tests_properties("verify_ts_${cert}_${ext}" PROPERTIES
                    ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                    DEPENDS "sign_ts_${cert}_${ext}"
                    WILL_FAIL TRUE)
                list(APPEND ALL_TESTS "verify_ts_${cert}_${ext}")
            endforeach(cert ${failed_certs})
        endforeach(ext ${extensions_all})

        # Verify with revoked certificate contains X509v3 CRL Distribution Points extension
        # Check X509v3 CRL Distribution Points extension, don't use "-CRLfile" and "-TSA-CRLfile" options
        # This test is expected to fail
        foreach(ext ${extensions_all})
            add_test(NAME "verify_ts_revoked_crldp_${ext}"
                COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
                "-time" "1567296000" # Signature verification time: Sep  1 00:00:00 2019 GMT
                "-CAfile" "${CERTS}/CACert.pem"
                "-TSA-CAfile" "${CERTS}/TSACA.pem"
                "-in" "${FILES}/ts_revoked.${ext}")
            set_tests_properties("verify_ts_revoked_crldp_${ext}" PROPERTIES
                ENVIRONMENT "HTTP_PROXY=;http_proxy=;"
                DEPENDS "sign_ts_revoked_${ext}"
                WILL_FAIL TRUE)
            list(APPEND ALL_TESTS "verify_ts_revoked_crldp_${ext}")
        endforeach(ext ${extensions_all})

### Cleanup ###
    # Stop HTTP server
        if(STOP_SERVER)
            add_test(NAME "stop_server"
            COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/client_http.py")
            set_tests_properties("stop_server" PROPERTIES
                DEPENDS "${ALL_TESTS}")
            list(APPEND ALL_TESTS "stop_server")
        else(STOP_SERVER)
            message(STATUS "Keep HTTP server after tests")
        endif(STOP_SERVER)

    else(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0.0" OR CURL_FOUND)
        message(STATUS "CTest skips some tests")
    endif(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0.0" OR CURL_FOUND)

### Verify crafted timestamps ###

    # The signer certificate is valid only during 2018; tokens are signed with
    # the test TSA key and need no timestamping server
    add_test(NAME "make_crafted_timestamps"
        COMMAND ${Python3_EXECUTABLE} "${TEST_DIR}/make_crafted_timestamps.py"
        "--osslsigncode" ${OSSLSIGNCODE}
        "--certs" "${CERTS}"
        "--in" "${FILES}/unsigned.exe"
        "--out" "${FILES}")
    set_tests_properties("make_crafted_timestamps" PROPERTIES
        DEPENDS "start_server")
    list(APPEND ALL_TESTS "make_crafted_timestamps")

    # ok: a valid 2018 timestamp; the others are expected to fail:
    # late: a valid 2030 timestamp, when the certificate had expired
    # empty, short: an empty or 1-byte message imprint
    # two_attrs: the 2030 timestamp and a second, unverifiable timestamp attribute
    foreach(crafted "ok" "late" "empty" "short" "two_attrs")
        add_test(NAME "verify_crafted_ts_${crafted}"
            COMMAND ${Python3_EXECUTABLE} ${EXEC} ${OSSLSIGNCODE} "verify"
            "-CAfile" "${CERTS}/CACert.pem"
            "-CRLfile" "${CERTS}/CACertCRL.pem"
            "-TSA-CAfile" "${CERTS}/TSACA.pem"
            "-TSA-CRLfile" "${CERTS}/TSACertCRL.pem"
            "-ignore-cdp"
            "-in" "${FILES}/ts_crafted_${crafted}.exe")
        set_tests_properties("verify_crafted_ts_${crafted}" PROPERTIES
            DEPENDS "make_crafted_timestamps")
        if(NOT crafted STREQUAL "ok")
            set_tests_properties("verify_crafted_ts_${crafted}" PROPERTIES
                WILL_FAIL TRUE)
        endif(NOT crafted STREQUAL "ok")
        list(APPEND ALL_TESTS "verify_crafted_ts_${crafted}")
        set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/ts_crafted_${crafted}.exe")
    endforeach(crafted "ok" "late" "empty" "short" "two_attrs")

    # Delete test files
    set(names "signed" "nested" "revoked" "removed" "added" "attached_mismatch")
    foreach(ext ${extensions_all})
        foreach(name ${names})
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/${name}.${ext}")
        endforeach(name ${names})
        foreach(cert ${pem_certs})
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/ts_${cert}.${ext}")
        endforeach(cert ${pem_certs})
        foreach(format ${formats})
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/${ext}.${format}")
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/${ext}.${format}")
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/attached_${format}.${ext}")
            set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/data_${ext}.${format}")
            foreach(data_format ${formats})
                set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/signed_data_${ext}_${format}.${data_format}")
                set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/attached_data_${data_format}_${format}.${ext}")
            endforeach(data_format ${formats})
        endforeach(format ${formats})
        set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/jreq.tsq")
        set(OUTPUT_FILES ${OUTPUT_FILES} "${FILES}/jresp.tsr")
    endforeach(ext ${extensions_all})

    set(OUTPUT_FILES ${OUTPUT_FILES}
        "${FILES}/data_nopagehash_exe.der" "${FILES}/signed_data_nopagehash_exe.der"
        "${FILES}/attached_skip_verify.exe" "${FILES}/attached_skip_verify_pagehash.exe"
        "${FILES}/attached_skip_verify_nosigner.exe" "${FILES}/attached_skip_verify_nest.exe"
        "${FILES}/nested_skip_verify.exe" "${FILES}/nested_skip_verify.der"
        "${FILES}/attached_skip_verify_nested_sigin.exe")

    add_test(NAME "remove_files"
        COMMAND ${CMAKE_COMMAND} -E rm -f ${OUTPUT_FILES})

    set_tests_properties("remove_files" PROPERTIES
        DEPENDS "${ALL_TESTS}")

endif(Python3_FOUND AND NOT cryptography_error)


#[[
Local Variables:
    c-basic-offset: 4
    tab-width: 4
    indent-tabs-mode: nil
End:
    vim: set ts=4 expandtab:
]]
