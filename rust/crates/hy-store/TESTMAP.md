# TESTMAP: storage core (durable, storelog, store v3, native)

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

Scope: tests/test_durable.py, tests/test_storelog.py, tests/test_store_v3.py, tests/test_native.py (126 tests).
BB = black-box (passes unchanged against `HYDRALYSIS_IMPL=rust` through the public surface).
WB = white-box (patches Python internals such as os.fsync, os.replace, `_VERIFIED`, `_identity`, `_snapshot`); re-expressed as a Rust test with the same case.

Results: the Python implementation passes all four files. Under `HYDRALYSIS_IMPL=rust` the WB rows fail by construction (they patch Python internals that the Rust layer does not have); every other row passes unchanged (the surrogate case after the shim fix). Evidence and bundle rows: the last section of this file. Lineage, backups and events: TESTMAP_lineage.md.

Rust twins: hy-core/tests/durable.rs, hy-core/tests/durable_twins.rs, hy-store/tests/storelog.rs, hy-store/tests/storelog_twins.rs. Differential Python-vs-Rust: tests/test_rust_storage_parity.py.

| Python test | Class | Under HYDRALYSIS_IMPL=rust | Rust twin / note |
|---|---|---|---|
| test_durable::AtomicWrite::test_writes_replaces_and_leaves_no_temporary | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::writes_replaces_and_leaves_no_temporary |
| test_durable::AtomicWrite::test_the_data_is_fsynced_before_the_replace | WB | fails under rust (patches Python internals) | none directly (no fsync hook in Rust): the order is structural in fsio::atomic_write_point (write_new + sync_all, then replace_file); the crash ordering is covered by durable.rs::killing_the_writer_before_the_replace_keeps_the_old_content and ::killing_the_writer_after_the_replace_leaves_the_new_content. GAP: the fsync order itself is not asserted |
| test_durable::AtomicWrite::test_permission_error_is_retried_through_a_monkeypatched_os_replace | WB | fails under rust (patches Python internals) | hy-core/tests/durable.rs::a_denied_replace_is_retried_until_the_holder_lets_go (a real sharing violation instead of a patched os.replace) |
| test_durable::AtomicWrite::test_native_move_is_retried_too_and_backoff_is_capped | WB | fails under rust (patches Python internals) | durable.rs::a_denied_replace_is_retried_until_the_holder_lets_go + durable_twins.rs::the_backoff_starts_at_50ms_doubles_is_capped_at_500ms_and_stays_within_ten_seconds |
| test_durable::AtomicWrite::test_a_replace_that_stays_denied_raises_after_the_budget_and_leaves_the_old_file | WB | fails under rust (patches Python internals) | durable_twins.rs::a_replace_that_stays_denied_raises_after_the_budget_and_leaves_the_old_file |
| test_durable::AtomicWrite::test_other_errors_are_not_retried | WB | fails under rust (patches Python internals) | durable_twins.rs::other_errors_are_not_retried |
| test_durable::AtomicWrite::test_the_native_move_really_replaces_an_existing_file | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::the_native_move_really_replaces_an_existing_file |
| test_durable::AtomicWrite::test_killing_the_writer_between_the_temporary_and_the_replace_keeps_the_old_content | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::killing_the_writer_before_the_replace_keeps_the_old_content |
| test_durable::AtomicWrite::test_killing_the_writer_after_the_replace_leaves_the_new_content | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::killing_the_writer_after_the_replace_leaves_the_new_content |
| test_durable::AtomicWrite::test_a_non_atomic_writer_killed_midway_is_detected_and_the_previous_version_is_returned | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_non_atomic_writer_killed_midway_is_detected_and_the_previous_version_is_returned |
| test_durable::AtomicWrite::test_the_hook_is_inert_without_test_mode | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::the_hook_is_inert_without_test_mode |
| test_durable::SealedJson::test_round_trip_seals_a_canonical_body_and_keeps_the_previous_version | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::round_trip_seals_a_canonical_body_and_keeps_the_previous_version |
| test_durable::SealedJson::test_a_write_over_a_valid_record_fsyncs_the_record_only_not_its_backup | WB | fails under rust (patches Python internals) | none directly (sync=false for the .bak is structural in sealed::keep_previous). GAP: not asserted |
| test_durable::SealedJson::test_zero_length_returns_the_previous_version_not_empty | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::zero_length_and_torn_files_at_every_cut_return_the_old_content_never_empty |
| test_durable::SealedJson::test_a_torn_file_at_every_cut_returns_the_old_content_never_empty | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::zero_length_and_torn_files_at_every_cut_return_the_old_content_never_empty |
| test_durable::SealedJson::test_an_unpaired_surrogate_is_refused_not_sealed | BB | passes under HYDRALYSIS_IMPL=rust | no Rust twin: a lone surrogate cannot exist in a Rust str; the Python shim (_rust_store._refuse_surrogate) and hy-core sealed::classify keep the message and the reason |
| test_durable::SealedJson::test_a_mis_sealed_file_is_rejected | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_mis_sealed_file_is_rejected_and_no_valid_version_raises_store_corrupt_naming_both_paths |
| test_durable::SealedJson::test_a_missing_file_with_a_backup_returns_the_backup | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::zero_length_and_torn_files_at_every_cut_return_the_old_content_never_empty |
| test_durable::SealedJson::test_no_valid_version_raises_store_corrupt_naming_both_paths | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_mis_sealed_file_is_rejected_and_no_valid_version_raises_store_corrupt_naming_both_paths |
| test_durable::SealedJson::test_a_torn_file_with_no_backup_raises_store_corrupt | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::SealedJson::test_a_file_that_was_never_written_is_not_corruption | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_file_that_was_never_written_is_not_corruption |
| test_durable::SealedJson::test_a_pre_seal_record_loads_and_becomes_the_backup_of_the_first_sealed_write | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_pre_seal_record_loads_and_becomes_the_backup_of_the_first_sealed_write |
| test_durable::SealedJson::test_a_bad_file_never_replaces_the_good_backup_and_is_preserved_aside | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_bad_file_never_replaces_the_good_backup_and_is_preserved_aside |
| test_durable::SealedJson::test_oversize_and_reserved_keys_are_refused_before_anything_is_written | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::oversize_and_reserved_keys_are_refused_before_anything_is_written |
| test_durable::SealedJson::test_update_sealed_loses_no_update_across_processes | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::update_sealed_loses_no_update_across_threads (threads; the Python test uses processes and passes under rust) |
| test_durable::StoreIntegration::test_never_written_store_is_the_empty_one | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_save_then_load_round_trips_and_seals | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_a_v2_store_written_before_seals_loads_unchanged | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_torn_zero_length_and_mis_sealed_stores_return_the_previous_edits_never_none | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_a_missing_store_with_a_backup_returns_the_backup | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_no_valid_version_is_store_corrupt_not_start_empty | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_a_store_of_another_build_is_refused_not_replaced_by_the_backup | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::StoreIntegration::test_the_history_limit_message_is_kept | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RecordFiles::test_write_json_seals_and_read_json_unseals_with_the_same_dict | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RecordFiles::test_read_json_falls_back_and_raises_store_corrupt | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RecordFiles::test_target_registry_and_job_records_are_sealed_and_survive_a_torn_file | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RecordFiles::test_a_hand_edited_sealed_record_is_detected | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::DaemonConfig::test_it_is_the_plain_json_the_launcher_reads_with_no_seal_no_backup_and_no_temporary | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::DaemonConfig::test_it_writes_through_durable_atomic_write_and_only_when_the_content_changed | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::DaemonConfig::test_a_writer_killed_before_the_replace_leaves_the_previous_config_whole | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::DaemonConfig::test_a_torn_config_is_rewritten_not_trusted | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_a_record_is_sealed_on_disk_and_reads_back_without_its_seal | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_a_record_that_was_never_written_is_empty_and_a_pre_seal_record_loads_as_it_is | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_a_torn_or_mis_sealed_file_falls_back_to_the_previous_version_and_never_reads_empty | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_the_mailbox_error_contract_of_the_readers_is_unchanged | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_releasing_the_executable_lock_removes_the_record_and_its_previous_version | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::RuntimeMailbox::test_a_writer_killed_before_the_replace_leaves_the_previous_record_whole | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::AppendLogTests::test_the_line_format_is_crc_hex8_space_json_lf_with_zlib_crc32 | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::the_line_format_is_crc_hex8_space_json_lf_with_zlib_crc32 |
| test_durable::AppendLogTests::test_a_cut_at_every_offset_of_the_last_line_is_read_then_repaired_then_clean | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_cut_at_every_offset_of_the_last_line_is_read_then_repaired_then_clean |
| test_durable::AppendLogTests::test_a_fragment_without_lf_is_never_valid_even_when_its_crc_matches | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_fragment_without_lf_is_never_valid_even_when_its_crc_matches |
| test_durable::AppendLogTests::test_several_invalid_lines_at_the_end_are_one_torn_tail | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::several_invalid_lines_at_the_end_are_one_torn_tail_and_mid_log_corruption_is_refused |
| test_durable::AppendLogTests::test_mid_log_corruption_is_refused_by_the_reader_and_by_the_writer | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::several_invalid_lines_at_the_end_are_one_torn_tail_and_mid_log_corruption_is_refused |
| test_durable::AppendLogTests::test_an_unknown_crc_prefix_or_bad_json_after_a_valid_crc_is_invalid | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::an_unknown_crc_prefix_or_bad_json_after_a_valid_crc_is_invalid |
| test_durable::AppendLogTests::test_a_crash_inside_the_repair_heals_on_the_next_append | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_crash_inside_the_repair_heals_on_the_next_append |
| test_durable::AppendLogTests::test_a_writer_killed_in_the_middle_of_an_append_is_followed_by_a_normal_successful_append | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::a_writer_killed_in_the_middle_of_an_append_is_followed_by_a_normal_successful_append |
| test_durable::AppendLogTests::test_a_failed_append_forces_a_check_before_the_next_one | WB | fails under rust (patches Python internals) | durable_twins.rs::a_failed_append_forces_a_check_before_the_next_one_and_a_foreign_fragment_is_repaired |
| test_durable::AppendLogTests::test_a_fragment_left_by_another_process_after_this_one_verified_is_still_repaired | WB | fails under rust (patches Python internals) | durable_twins.rs::a_fragment_left_by_another_process_after_this_one_verified_is_still_repaired |
| test_durable::AppendLogTests::test_a_foreign_garbage_line_that_ends_in_lf_is_also_repaired_on_the_next_acquisition | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::AppendLogTests::test_the_cheap_check_scans_nothing_when_the_log_is_as_this_process_left_it | WB | fails under rust (patches Python internals) | durable_twins.rs::the_cheap_check_scans_nothing_when_the_log_is_as_this_process_left_it + ::the_writers_first_acquisition_scans_once_and_never_again (scan counter) |
| test_durable::AppendLogTests::test_a_log_larger_than_the_32_mib_localio_budget_is_read_scanned_and_appended_to | WB | fails under rust (patches Python internals) | durable.rs::a_log_larger_than_the_metadata_budget_is_read_scanned_and_appended_to + durable_twins.rs::the_writers_first_acquisition_scans_once_and_never_again |
| test_durable::AppendLogTests::test_the_tail_read_finds_the_last_valid_line_across_garbage_and_long_lines | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::the_tail_read_finds_the_last_valid_line_across_garbage_and_long_lines |
| test_durable::AppendLogTests::test_an_append_to_a_missing_log_creates_it_and_the_caller_may_hold_the_lock | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::an_append_to_a_missing_log_creates_it_and_the_caller_may_hold_the_lock |
| test_durable::AppendLogTests::test_the_writer_lock_excludes_a_second_writer | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::the_writer_lock_excludes_a_second_writer |
| test_durable::AppendLogTests::test_concurrent_writer_processes_lose_no_line_and_tear_none | BB | passes under HYDRALYSIS_IMPL=rust | durable.rs::concurrent_writers_lose_no_line_and_tear_none (threads) |
| test_durable::TwoProcessWriters::test_a_appends_b_is_killed_mid_line_a_appends_again_and_a_repair_is_recorded | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::TwoProcessWriters::test_the_same_with_a_rollback_append_and_with_a_backups_log_append | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::TwoProcessWriters::test_a_foreign_writer_leaves_a_terminated_but_invalid_line_and_a_still_repairs_it | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::TwoProcessWriters::test_control_a_valid_line_from_another_process_needs_no_repair | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::WriteGate::test_owned_files_write_records_only_through_durable | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::WriteGate::test_no_new_write_site_appears_in_the_rest_of_src | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::WriteGate::test_record_helpers_are_the_only_json_writers_and_nothing_dumps_json_to_a_file | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_durable::WriteGate::test_the_follow_up_table_is_counted | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::Appending::test_a_mutation_is_one_framed_row_and_the_snapshot_is_not_rewritten | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::a_mutation_is_one_framed_row_and_the_snapshot_is_not_rewritten |
| test_storelog::Appending::test_the_row_is_fsynced_before_save_returns | WB | fails under rust (patches Python internals) | none directly (raw_append calls sync_all before returning). GAP: not asserted; durability is exercised by the kill-point twin storelog.rs::kill_points_of_an_append_and_of_a_compaction_... |
| test_storelog::Appending::test_an_unchanged_store_writes_nothing | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::an_unchanged_store_writes_nothing |
| test_storelog::Appending::test_the_budget_is_refused_before_anything_is_written | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::the_budget_is_refused_before_anything_is_written |
| test_storelog::ReviewFixes::test_a_failed_compaction_after_the_row_is_durable_is_not_reported_as_a_failed_write | WB | fails under rust (patches Python internals) | hy-store/tests/storelog.rs::a_failed_compaction_after_the_row_is_durable_is_not_reported_as_a_failed_write (a directory in place of the .bak makes the snapshot write fail) |
| test_storelog::ReviewFixes::test_a_failed_trim_after_the_snapshot_is_not_reported_either | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs failed-compaction twin (a trim failure shares the upkeep path); the Python test patches storelog._trim |
| test_storelog::ReviewFixes::test_a_size_triggered_compaction_is_not_followed_at_once_by_another | WB | fails under rust (patches Python internals) | storelog.rs::a_size_triggered_compaction_is_not_followed_at_once_by_another |
| test_storelog::ReviewFixes::test_a_reader_whose_snapshot_was_replaced_twice_meanwhile_reads_again | WB | fails under rust (patches Python internals) | hy-store/tests/storelog_twins.rs::a_reader_whose_snapshot_was_replaced_meanwhile_reads_again |
| test_storelog::ReviewFixes::test_the_per_process_caches_are_bounded | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::the_per_process_caches_are_bounded |
| test_storelog::Equivalence::test_random_mutation_sequences_load_identically_with_compaction | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::random_mutation_sequences_load_identically_with_compaction + tests/test_rust_storage_parity.py::StoreLog |
| test_storelog::CleanOnce::test_cleaning_a_clean_record_gives_it_back | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::CleanOnce::test_the_fast_path_writes_what_the_full_clean_writes | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::LoadCache::test_a_warm_load_does_not_clean_the_records_again_and_gives_a_private_copy | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::LoadCache::test_a_file_that_becomes_stable_during_the_load_is_still_cached | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::LoadCache::test_every_write_and_an_in_place_rewrite_of_the_same_size_are_seen | BB | passes under HYDRALYSIS_IMPL=rust | - |
| test_storelog::Recovery::test_a_damaged_main_file_reads_the_newest_state_from_the_backup_and_the_log | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::a_damaged_main_file_reads_the_newest_state_from_the_backup_and_the_log |
| test_storelog::Recovery::test_a_torn_log_tail_is_ignored_and_repaired_by_the_next_append | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::a_torn_log_tail_is_ignored_and_repaired_by_the_next_append |
| test_storelog::Recovery::test_corruption_inside_the_log_is_store_corrupt | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::corruption_inside_the_log_is_store_corrupt |
| test_storelog::Recovery::test_a_snapshot_without_an_anchor_never_takes_a_stale_log | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::a_snapshot_without_an_anchor_never_takes_a_stale_log |
| test_storelog::Recovery::test_another_writer_between_two_of_mine_is_seen | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::another_writer_between_two_of_mine_is_seen |
| test_storelog::Crashes::test_kill_points_of_an_append | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::kill_points_of_an_append_and_of_a_compaction_leave_the_last_acknowledged_state_or_the_new_one |
| test_storelog::Crashes::test_kill_points_of_a_compaction | BB | passes under HYDRALYSIS_IMPL=rust | storelog.rs::kill_points_of_an_append_and_of_a_compaction_leave_the_last_acknowledged_state_or_the_new_one |
| test_store_v3::Migration::test_a_v2_store_loads_upgrades_and_is_kept_once_as_v2_bak | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Migration::test_a_sealed_v2_store_migrates_the_same_way | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Migration::test_a_v1_store_is_kept_as_v1_bak | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Migration::test_a_v2_reader_refuses_the_v3_file_so_it_is_preserved | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Migration::test_a_v2_store_never_silently_empties | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Sealing::test_a_hand_stripped_seal_on_a_v3_store_is_store_corrupt | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Sealing::test_a_stripped_seal_is_not_answered_from_an_older_sealed_copy | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Sealing::test_a_torn_v3_store_falls_back_to_its_backup | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Sealing::test_a_pre_seal_v2_store_still_loads_once | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Sealing::test_has_overlays_and_expected_state_see_the_overlays_when_only_the_backup_is_left | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_a_subset_commit_with_a_skipped_record_below_a_committed_one_replays_the_skipped_one | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_the_marker_of_a_program_built_before_the_commit_no_longer_matches | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_a_v2_style_marker_matches_only_generation_zero_with_an_empty_committed_set | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_a_reverted_commit_makes_its_records_pending_again | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_the_commit_entry_is_validated_on_load | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CommittedSet::test_the_working_copy_replays_only_the_pending_records | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Effects::test_an_edit_records_its_effects_seq_and_attribution | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Effects::test_a_script_that_reports_no_effects_leaves_the_record_before_unknown | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Effects::test_effects_are_validated | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Effects::test_the_field_vocabulary_derives_from_the_options_alone | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_the_earlier_record_of_a_chain_is_refused_with_its_dependents_named | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_cascade_removes_the_chain_and_leaves_other_subjects | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_the_last_record_of_a_chain_reverts_freely | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_a_legacy_record_without_effects_is_a_chain_by_its_options | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_reverting_by_batch_id_removes_the_whole_batch | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_a_committed_record_is_refused_with_already_committed | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Revert::test_cascade_must_be_a_boolean | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Changes::test_status_show_changes_lists_records_with_effects_and_commit_state | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::Changes::test_status_options_are_validated | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_store_v3::CrashWindow::test_a_kill_between_the_engine_apply_and_the_store_write_is_healed_by_the_marker | BB | passes under HYDRALYSIS_IMPL=rust (workcopy + storelog + durable on the Rust layer) | - |
| test_native::Twin::test_python_twin_matches_the_reference_scan | BB | passes under HYDRALYSIS_IMPL=rust | durable_twins.rs::frame_lines_agree_with_the_per_line_parse + tests/test_rust_storage_parity.py::Logs::test_scan_of_mutated_logs_is_identical |
| test_native::Twin::test_the_native_helper_matches_the_python_twin | BB | passes under HYDRALYSIS_IMPL=rust | as above (hydralysis_native.frame_lines is untouched by this work; the Rust port frame_lines is checked against the per-line parse) |

## Python seams

White-box Python tests patch a Python object (`os.fsync`, `os.replace`, `durable.replace_file`, a private helper) and assert
that it was called or reacted to. The Rust path does the work without calling it, so under `HYDRALYSIS_IMPL=rust` the routed
function answers with the original Python function while a watched object is not the one captured at install. The guard is
`src/hydralysis/_seams.py` (`Seam.active()`: `getattr(owner, name) is original` per watched pair; no allocation, a handful of
pairs per call), so the production Rust path pays a few identity comparisons. No test was edited to make it pass.

| Routed function | Python original runs while any of these is patched | Tests that need it |
|---|---|---|
| `durable.atomic_write`, `replace_file` | `os.fsync`, `os.replace`, `durable._replace_once`, `_move_file_ex`, `_sleep`, `NATIVE_MOVE`, `_write_file`, `_fsync_directory`, `_die`, `replace_file` | test_durable::AtomicWrite (5) |
| `durable.write_sealed` | the above, plus `durable.atomic_write`, `_keep_previous` | test_durable::SealedJson::test_a_write_over_a_valid_record_fsyncs_the_record_only_not_its_backup |
| `durable.inspect_file`, `read_sealed_info`, `read_sealed` | `durable.read_bytes`, `localio.read_bytes`, `localio._kernel` | test_localio::LocalMetadataReadTests::test_access_denied_keeps_native_code_and_filename_without_retry |
| `AppendLog.append`, `repair` | the file seam, plus `os.write`, `AppendLog._raw_append`, `_check_tail`, `_repair_tail`, `_append_locked`, `durable.scan_file`, `file_lock`, `atomic_write` | test_durable::AppendLogTests (4), test_commit / test_backups::publish_torn |
| `durable._VERIFIED` | not a guard: a mapping over the Rust memo (`get`, `[]`, `in`, `pop`, `clear`), so the Python fallback and the tests see the memo the Rust writer keeps | test_durable::AppendLogTests |
| `storelog.save`, `known_edits` | the file, write and log seams, plus `durable.write_sealed`, `storelog._snapshot`, `_trim`, `_current`, `_fits` | test_storelog::Appending::test_the_row_is_fsynced_before_save_returns, ReviewFixes (3) |
| `storelog.read` | `durable.scan_file`, `storelog._identity`, `_rows` | test_storelog::ReviewFixes::test_a_reader_whose_snapshot_was_replaced_twice_meanwhile_reads_again |
| `lineage.append_current` | the log seams, plus `lineage.current_log` | test_commit / test_backups::FaultMatrix::publish_torn (measures `_raw_append`) |
| `lineage.verify_head`, `tampered`, `status` | `lineage.verify_manifest`, `read_manifest`, `manifest_file_sha256`, `tree_hash`, `tree_files`, `_tree_signature`, `_verified_problems` | test_commit::Tamper::test_an_unchanged_generation_is_not_rehashed_and_a_changed_one_is |
| `runtime_events.EventLog` | not a fallback (the log state is in Rust): while `os.write` is patched the records are written through `os.write` by a writer hook (`hy_store::events::EventLog::set_writer`), so the patched function fails the write and the counters and `error` say so | test_runtime_capture::EventChain / CaptureWindow (2) |

Behaviour difference fixed in Rust, not guarded: the reason of an unreadable record file. Python words it
`unparseable (<str(JSONDecodeError)>)`; serde_json words it differently, and test_exporting matches on Python's. `hy-core::pyjson`
reproduces the CPython wording (messages, line/column/char, UnicodeDecodeError ranges) on the error path only;
`tests/test_rust_pyjson.py` compares it with Python over 50 hand-picked and about 1400 mutated documents (and 300000 more were
compared by hand: the only differences are documents with a lone surrogate escape, the known gap below). Known gap, unchanged: Python reads `NaN` / `Infinity` and lone
surrogate escapes, which `serde_json::Value` cannot hold.

## A write is never seen empty or torn

`hy-core/tests/atomic_stress.rs` (writers replace one COMPLETE.json-like path while readers loop; `HY_STRESS_SECS`, `HY_STRESS_DIR`
to compare D: and E:, `HY_STRESS_NOISE` fsync threads for a slow disk) and `tests/test_atomic_stress.py` (writer processes, run under
`HYDRALYSIS_IMPL=rust` and unset). A reader must see a complete earlier or later version: never empty, never mixed, never a record that
needs its `.bak`. Measured: no reader ever saw a bad file (0.6 to 1.6 million reads per disk and implementation, 20 s per case). One hole found and fixed in
Rust: `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` is refused with ERROR_ACCESS_DENIED for as long as a reader holds the destination open,
even one that shares delete, so a writer facing readers that always have the file open gave up after its 10 s retry budget
(`atomic_write_while_readers_hold_the_file_open`). `fsio::replace_once` on Windows is now a POSIX-semantics rename (`std::fs::rename`)
followed by a best-effort flush of the destination, in place of MOVEFILE_WRITE_THROUGH. The Python reference still has the limit (a
refused write, not a torn read); the Python stress test tolerates it only when `HYDRALYSIS_IMPL` is unset.

## Evidence, bundle and ledger (formerly `TESTMAP_evidence.md`)

Every test of `tests/test_evidence.py`, `test_evidence_model.py`, `test_evidence_bundle.py`, `test_evidence_parity.py` (and `test_bundles.py`, see the end), with its Rust counterpart.
Rust tests live in `rust/crates/hy-store/tests/` (`evidence_ledger.rs`, `bundle_tests.rs`, `evidence_parity.rs`, `diff_python.rs`). Run with
`RUSTC_WRAPPER= CC_KNOWN_WRAPPER_CUSTOM= cargo test -p hy-store` and set `HYDRALYSIS_TEST_ROOT` to a fast drive (SQLite commits fsync: 100-500 ms each on `E:`, 5 ms on `C:`).

Classification: **black-box** = uses only the public surface of `hydralysis.evidence` / `evidence_bundle` (plus raw sqlite3 on the ledger file), so it should pass unchanged against `HYDRALYSIS_IMPL=rust` once the PyO3 binding exposes that surface; every test is ALSO re-expressed in Rust with the same cases. **white-box** = reaches into internals (`SCHEMA`, `COLUMNS`, private `_subjects` / `_replay` / `_jsonl` / ... helpers) or asserts storage-internal rows; the Rust test is authoritative.

| old test | class | new Rust test | notes |
|---|---|---|---|
| test_evidence.py::Ledger::test_concurrent_writers_all_land | black-box | `evidence_ledger::concurrent_writers_all_land` | 4 threads x 40 claims instead of 4 processes (SQLite WAL + busy timeout is the mechanism under test) |
| test_evidence.py::Ledger::test_supersession_keeps_the_old_claim_and_filters_it | black-box | `evidence_ledger::supersession_keeps_the_old_claim_and_filters_it` |  |
| test_evidence.py::Ledger::test_export_lists_current_claims_and_superseded_ones | black-box | `evidence_ledger::export_lists_current_claims_and_superseded_ones` |  |
| test_evidence.py::Ledger::test_a_first_release_ledger_is_upgraded_in_place | white-box | `evidence_ledger::a_first_release_ledger_is_upgraded_in_place` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::ContentAddressedId::test_the_id_is_stable_across_key_order | black-box | `evidence_ledger::the_id_is_stable_across_key_order` |  |
| test_evidence_model.py::ContentAddressedId::test_the_id_is_pinned_so_that_stored_ids_never_orphan | black-box | `evidence_ledger::the_id_is_pinned_so_that_stored_ids_never_orphan` |  |
| test_evidence_model.py::ContentAddressedId::test_the_id_is_stable_across_sessions | black-box | `evidence_ledger::the_id_is_stable_across_sessions` | two ledgers/writers in one process instead of two interpreters with different PYTHONHASHSEED (Rust has no hash seed); ids are cross-checked against Python in diff_python.rs |
| test_evidence_model.py::ContentAddressedId::test_the_id_commits_the_content_and_not_the_writer | black-box | `evidence_ledger::the_id_commits_the_content_and_not_the_writer` |  |
| test_evidence_model.py::ContentAddressedId::test_the_key_order_of_utf16_not_of_code_points | black-box | `evidence_ledger::the_key_order_of_utf16_not_of_code_points` |  |
| test_evidence_model.py::ContentAddressedId::test_floats_big_integers_and_lone_surrogates_are_refused | black-box | `evidence_ledger::floats_and_big_integers_are_refused` | the lone-surrogate case cannot exist in a Rust &str (the type system refuses it); the float and 2**53 cases are ported with the same messages |
| test_evidence_model.py::ContentAddressedId::test_a_flipped_byte_is_rejected_on_read | white-box | `evidence_ledger::a_flipped_byte_is_rejected_on_read` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::ContentAddressedId::test_a_flipped_id_and_a_flipped_coverage_are_rejected_too | white-box | `evidence_ledger::a_flipped_id_and_a_flipped_coverage_are_rejected_too` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::ContentAddressedId::test_restating_a_superseding_claim_is_idempotent_even_after_its_predecessor_is_superseded | black-box | `evidence_ledger::restating_a_superseding_claim_is_idempotent_even_after_its_predecessor_is_superseded` |  |
| test_evidence_model.py::ContentAddressedId::test_a_claim_stated_twice_is_one_row | black-box | `evidence_ledger::a_claim_stated_twice_is_one_row` |  |
| test_evidence_model.py::ContentAddressedId::test_concurrent_writers_of_one_claim_leave_one_row | black-box | `evidence_ledger::concurrent_writers_of_one_claim_leave_one_row` | 6 threads instead of 6 processes |
| test_evidence_model.py::ContentAddressedId::test_supersession_is_an_evidence_link | black-box | `evidence_ledger::supersession_is_an_evidence_link` |  |
| test_evidence_model.py::ContentAddressedId::test_the_parameters_carry_the_probe_hash | black-box | `evidence_ledger::the_parameters_carry_the_probe_hash` |  |
| test_evidence_model.py::CoverageAndLimitations::test_a_claim_that_does_not_say_is_unknown | black-box | `evidence_ledger::a_claim_that_does_not_say_is_unknown` |  |
| test_evidence_model.py::CoverageAndLimitations::test_the_coverage_and_the_catalog_are_stored_with_the_row | black-box | `evidence_ledger::the_coverage_and_the_catalog_are_stored_with_the_row` |  |
| test_evidence_model.py::CoverageAndLimitations::test_a_capped_capture_never_presents_as_complete | black-box | `evidence_ledger::a_capped_capture_never_presents_as_complete` |  |
| test_evidence_model.py::CoverageAndLimitations::test_the_coverage_object_is_strict | black-box | `evidence_ledger::the_coverage_object_is_strict` |  |
| test_evidence_model.py::CoverageAndLimitations::test_the_states_are_those_of_the_reference | black-box | `evidence_ledger::the_states_are_those_of_the_reference` |  |
| test_evidence_model.py::LegacyLedger::test_legacy_rows_are_backfilled_and_verify | white-box | `evidence_ledger::legacy_rows_are_backfilled_and_verify` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::LegacyLedger::test_a_backfilled_row_has_the_id_of_the_same_claim_stated_today | white-box | `evidence_ledger::a_backfilled_row_has_the_id_of_the_same_claim_stated_today` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::LegacyLedger::test_the_backfill_is_not_repeated_and_new_rows_land_beside_it | white-box | `evidence_ledger::the_backfill_is_not_repeated_and_new_rows_land_beside_it` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::LegacyLedger::test_a_row_written_by_an_old_client_after_the_migration_is_backfilled_on_the_next_open | white-box | `evidence_ledger::a_row_written_by_an_old_client_after_the_migration_is_backfilled_on_the_next_open` | uses `evidence.SCHEMA` / `COLUMNS` to build a legacy ledger; Rust uses `evidence::SCHEMA` / `COLUMNS` |
| test_evidence_model.py::LegacyLedger::test_four_processes_opening_an_old_ledger_at_once_agree | white-box | `evidence_ledger::four_connections_opening_an_old_ledger_at_once_agree` | 4 OS threads with their own connections instead of 4 processes (the locking is SQLite's); processes are exercised by the Python original |
| test_evidence_bundle.py::ExportAndVerify::test_a_bundle_exports_and_verifies | black-box | `bundle_tests::a_bundle_exports_and_verifies` |  |
| test_evidence_bundle.py::ExportAndVerify::test_the_selection_filters_and_an_empty_selection_is_refused | black-box | `bundle_tests::the_selection_filters_and_an_empty_selection_is_refused` |  |
| test_evidence_bundle.py::ExportAndVerify::test_a_citation_without_its_capture_is_named_not_hidden | black-box | `bundle_tests::a_citation_without_its_capture_is_named_not_hidden` |  |
| test_evidence_bundle.py::ExportAndVerify::test_export_replaces_a_bundle_only_when_told_to_and_never_a_foreign_folder | black-box | `bundle_tests::export_replaces_a_bundle_only_when_told_to_and_never_a_foreign_folder` |  |
| test_evidence_bundle.py::ExportAndVerify::test_an_export_beside_a_busy_writer_is_a_consistent_snapshot | black-box | `bundle_tests::an_export_beside_a_busy_writer_is_a_consistent_snapshot` |  |
| test_evidence_bundle.py::Tampering::test_a_flipped_byte_in_any_file_is_caught | black-box | `bundle_tests::a_flipped_byte_in_any_file_is_caught` |  |
| test_evidence_bundle.py::Tampering::test_a_record_changed_with_the_manifest_repaired_still_fails_its_evidence_id | black-box | `bundle_tests::a_record_changed_with_the_manifest_repaired_still_fails_its_evidence_id` |  |
| test_evidence_bundle.py::Tampering::test_a_wrong_bundle_id_an_extra_file_a_missing_file_and_a_foreign_path_are_refused | black-box | `bundle_tests::a_wrong_bundle_id_an_extra_file_a_missing_file_and_a_foreign_path_are_refused` |  |
| test_evidence_bundle.py::Tampering::test_a_derived_file_that_says_something_else_is_refused | black-box | `bundle_tests::a_derived_file_that_says_something_else_is_refused` |  |
| test_evidence_bundle.py::ForgedRecords::test_each_hash_valid_but_invalid_record_fails_verify_and_import_and_leaves_the_ledger_empty | white-box | `bundle_tests::each_hash_valid_but_invalid_record_fails_verify_and_import_and_leaves_the_ledger_empty` | uses the private forge_bundle helpers (`_subjects`, `_replay`, `_limitations`, `_jsonl`, `_json_bytes`, `_limitations_md`); Rust uses the public `subjects_of` / `replay_of` / `limitations_of` / `jsonl` / `json_bytes` / `limitations_md` |
| test_evidence_bundle.py::ForgedRecords::test_the_forged_bundle_of_the_review_is_refused_and_a_valid_one_still_imports | white-box | `bundle_tests::the_forged_bundle_of_the_review_is_refused_and_a_valid_one_still_imports` | uses the private forge_bundle helpers (`_subjects`, `_replay`, `_limitations`, `_jsonl`, `_json_bytes`, `_limitations_md`); Rust uses the public `subjects_of` / `replay_of` / `limitations_of` / `jsonl` / `json_bytes` / `limitations_md` |
| test_evidence_bundle.py::ForgedRecords::test_meta_that_is_not_an_object_is_a_bundle_error_with_a_code | white-box | `bundle_tests::meta_that_is_not_an_object_is_a_bundle_error_with_a_code` | uses the private forge_bundle helpers (`_subjects`, `_replay`, `_limitations`, `_jsonl`, `_json_bytes`, `_limitations_md`); Rust uses the public `subjects_of` / `replay_of` / `limitations_of` / `jsonl` / `json_bytes` / `limitations_md` |
| test_evidence_bundle.py::Compare::test_two_independent_exports_compare_equal_modulo_volatile_fields | black-box | `bundle_tests::two_independent_exports_compare_equal_modulo_volatile_fields` |  |
| test_evidence_bundle.py::Compare::test_a_different_bundle_is_classified | black-box | `bundle_tests::a_different_bundle_is_classified` |  |
| test_evidence_bundle.py::Compare::test_a_changed_claim_and_a_changed_capture_are_named | black-box | `bundle_tests::a_changed_claim_and_a_changed_capture_are_named` |  |
| test_evidence_bundle.py::Compare::test_compare_refuses_a_bundle_that_does_not_verify | black-box | `bundle_tests::compare_refuses_a_bundle_that_does_not_verify` |  |
| test_evidence_bundle.py::Import::test_a_bundle_imports_into_another_ledger_with_its_history | black-box | `bundle_tests::a_bundle_imports_into_another_ledger_with_its_history` |  |
| test_evidence_bundle.py::Import::test_a_second_import_adds_nothing | black-box | `bundle_tests::a_second_import_adds_nothing` |  |
| test_evidence_bundle.py::Import::test_a_tampered_bundle_imports_nothing | black-box | `bundle_tests::a_tampered_bundle_imports_nothing` |  |
| test_evidence_bundle.py::Import::test_a_history_that_diverged_is_reported_not_overwritten | black-box | `bundle_tests::a_history_that_diverged_is_reported_not_overwritten` |  |
| test_evidence_bundle.py::Payloads::test_no_game_payload_bytes_in_a_claim | black-box | `bundle_tests::no_game_payload_bytes_in_a_claim` |  |
| test_evidence_bundle.py::Payloads::test_bounded_captured_hex_is_allowed_and_a_big_capture_is_not | black-box | `bundle_tests::bounded_captured_hex_is_allowed_and_a_big_capture_is_not` |  |
| test_evidence_bundle.py::Payloads::test_a_bundle_that_carries_a_payload_does_not_verify | black-box | `bundle_tests::a_bundle_that_carries_a_payload_does_not_verify` |  |
| test_evidence_bundle.py::Payloads::test_the_bundle_of_this_suite_holds_only_fixture_text | black-box | `bundle_tests::the_bundle_of_this_suite_holds_only_fixture_text` |  |
| test_evidence_bundle.py::Surface::test_the_command_line_round_trip | black-box | (Python only) | black-box via HYDRALYSIS_IMPL=rust: `python -m hydralysis.evidence_bundle` is the Python argparse CLI and stays Python; the operations it calls are covered by the export/verify/compare/import tests and `the_capability_answers_like_the_python_handler` |
| test_evidence_bundle.py::Surface::test_the_capability_is_registered_and_answers | black-box | `bundle_tests::the_capability_answers_like_the_python_handler` | `api.handler('evidenceBundle')` registration stays a Python test (api.py is not part of hy-store); the `handle()` replies are ported against bundle::handle |
| test_evidence_parity.py::FieldsAndEnums::test_every_reference_field_has_a_counterpart_or_a_stated_gap | black-box | `evidence_parity::every_reference_field_has_a_counterpart_or_a_stated_gap` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::FieldsAndEnums::test_the_vocabularies_are_the_references | black-box | `evidence_parity::the_vocabularies_are_the_references` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::FieldsAndEnums::test_the_bundle_fields_have_a_counterpart_or_a_stated_gap | black-box | `evidence_parity::the_bundle_fields_have_a_counterpart_or_a_stated_gap` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::FieldsAndEnums::test_the_reference_commands_exist_for_every_operation_here | black-box | `evidence_parity::the_reference_commands_exist_for_every_operation_here` | the reference-checkout half is ported; the `python -m ... --help` half stays Python; needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::IdentityVectors::test_the_canonical_digest_equals_the_references_on_hard_values | black-box | `evidence_parity::the_canonical_digest_equals_the_references_on_hard_values` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::IdentityVectors::test_the_references_published_identity_is_reproduced | black-box | `evidence_parity::the_references_published_identity_is_reproduced` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |
| test_evidence_parity.py::IdentityVectors::test_a_flipped_byte_in_the_reference_vector_is_rejected_the_same_way | black-box | `evidence_parity::a_flipped_byte_in_the_reference_vector_is_rejected_the_same_way` | needs the reference checkout (node for IdentityVectors); returns early with a message when absent, as the Python skip does |

### tests/test_bundles.py (annotation bundles, PROTOCOL-3.md 4.9)

20 tests, not covered here: they exercise `hydralysis.annotations` export/import of *annotation* bundles against the fake daemon and the workcopy fixtures (`test_store_v3.Case`), which belong to the hy-views and hy-query tests. The file never touches `evidence.py` or `evidence_bundle.py`. Classes: `Export`, `ImportDryRun`, `ImportApply`. Owner: hy-views (commits). Its storage dependency (`durable`, `storelog`) is covered by hy-core / hy-store (see the storage core rows above).

### Additions with no Python original

- `diff_python.rs::python_and_rust_agree_on_ledger_bundle_and_text`: the same claims through both implementations; every column of every ledger row, the add_claim messages, every bundle file byte, the Markdown and JSONL export bytes and the `list_claims` text are identical; Rust verifies and imports the Python bundle; Python verifies and compares the Rust ledger and bundle.
- `diff_python.rs::rust_and_python_agree_on_the_error_messages_of_refused_claims`: `build_content` refusals have identical messages.
- `evidence_ledger.rs`: `integrity_errors_carry_code_and_row`, `the_time_format_matches_strftime`. `bundle_tests.rs`: `a_bundle_error_payload_has_the_python_shape`, `the_guard_counts_characters_and_names_the_path`, `splitlines_matches_python`.

### Python tests under `HYDRALYSIS_IMPL=rust` (PyO3 binding, `hydralysis_rs.evidence_call`)

`evidence.py` / `evidence_bundle.py` route their public functions through `src/hydralysis/_rust_evidence.py` when the
variable is `rust`. Result of `tests.test_evidence tests.test_evidence_model tests.test_evidence_parity
tests.test_evidence_bundle` (60 tests, unchanged): **60 pass under Rust**; under Python 59 pass and 1 errors
(`test_an_export_beside_a_busy_writer_is_a_consistent_snapshot`, a 120 s subprocess timeout on the slow E: drive, not a
logic failure; it passed in the Rust run).

Routed (black-box): `canonical_json`, `canonical_digest`, `compute_evidence_id`, `check_limitation_code`,
`normalize_coverage`, `derived_limitations`, `merge_limitations`, `check_from_trace`, `build_content`,
`verify_content`, `check_content`, `check_meta`, `add_claim`, `query`, `get_claim`, `verify_ledger`,
`records_for_bundle`, `import_records`, `list_claims`, `export`; bundle: `guard_payload`, `check_pin`, `stub_pin`,
`export_bundle`, `load_bundle`, `verify_bundle`, `compare_bundles`, `import_bundle`, `handle`.

Left in Python (white-box, they take or return sqlite objects): `connect`, `_insert`, `_select`, `_backfill`,
`decode_row`, `verify_row`, `content_of_row`, and the CLI `main`. No test of the four files fails because of this.

Known flake: `test_concurrent_writers_all_land` can raise `database is locked` on E: when the machine is loaded
(SQLite's busy handler starves one of four writers past 15 s); it passes alone on E: (30 s) and on C: (2-3 s), in both
implementations.
