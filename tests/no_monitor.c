/* Appended to the unmodified no-monitor function bodies by test_drivers.py. */
int madrid_no_monitor_test(void)
{
    unsigned char sample = 0;
    return image4_v2_set_nonce_digest(&sample, &sample, 1) == 0xffff &&
           image4_v2_roll_nonce(&sample) == 0xffff &&
           image4_v2_load_diavlo_root_ca(&sample, 1, &sample, 1) == 0xffff &&
           image4_v2_load_local_policy(&sample, 1) == 0xffff &&
           image4_v2_load_diavlo_root_ca(NULL, 1, &sample, 1) == 3 &&
           image4_v2_load_diavlo_root_ca(&sample, 1, &sample, 0) == 3 &&
           image4_v2_load_local_policy(NULL, 1) == 3 &&
           image4_v2_load_local_policy(&sample, 0) == 3 &&
           sample == 0;
}
