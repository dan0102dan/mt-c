#include "greatest.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/hosts.h"

TEST hosts_aliases_normalization_multiple_addresses_and_ids(void)
{
    const char *text = "\xef\xbb\xbf# hosts\r\n"
        " 149.154.167.220 My.Telegram.ORG. desktop.telegram.org # aliases\r\n"
        "149.154.167.220 my.telegram.org\n"
        "2001:0DB8:0:0:0:0:0:1 My.Telegram.ORG\n"
        "2001:db8::1 my.telegram.org\n"
        "192.0.2.2 my.telegram.org\n"
        "\t# ignored\n";
    mt_hosts_record_t **rules = NULL;
    size_t count = 0;
    ASSERT_EQ(MT_OK, mt_hosts_parse(text, &rules, &count, NULL));
    ASSERT_EQ(4u, count);
    ASSERT_STR_EQ("my.telegram.org", rules[0]->rule);
    ASSERT_STR_EQ("149.154.167.220", rules[0]->address);
    ASSERT_STR_EQ("desktop.telegram.org", rules[1]->rule);
    ASSERT_STR_EQ("2001:db8::1", rules[2]->address);
    ASSERT_STR_EQ("192.0.2.2", rules[3]->address);
    for (size_t i = 0; i < count; i++) {
        ASSERT(rules[i]->enable);
        ASSERT_FALSE(mt_id_is_zero(rules[i]->id));
        for (size_t j = 0; j < i; j++) { ASSERT_FALSE(mt_id_equal(rules[i]->id, rules[j]->id)); }
    }
    mt_hosts_records_free(rules, count);
    PASS();
}

TEST malformed_subscription_never_returns_partial_records(void)
{
    const char *invalid[] = {
        "192.0.2.1 valid.test\n300.1.2.3 bad.test\n",
        "192.0.2.1 valid.test\n192.0.2.2\n",
        "192.0.2.1 valid.test\n192.0.2.2 *.example.org\n",
        "192.0.2.1 valid.test\n192.0.2.2 https://example.org\n",
        "192.0.2.1 valid.test\n2001:db8::1/64 bad.test\n",
        "192.0.2.1 valid.test\nfe80::1%eth0 bad.test\n",
        "192.0.2.1 valid.test\n192.0.2.2 -bad.test\n",
        "192.0.2.1 valid.test\n192.0.2.2 bad-.test\n",
        "192.0.2.1 valid.test\n192.0.2.2 bad..test\n",
        "192.0.2.1 valid.test\n192.0.2.2 _srv.test\n",
        "192.0.2.1 valid.test\n192.0.2.2 test..\n",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        mt_hosts_record_t **rules = NULL;
        size_t count = 900;
        ASSERT_EQ(MT_ERR_INVAL, mt_hosts_parse(invalid[i], &rules, &count, NULL));
        ASSERT(rules == NULL);
        ASSERT_EQ(0u, count);
    }
    PASS();
}

TEST empty_cancelled_and_oversized_sources_are_distinct(void)
{
    mt_hosts_record_t **rules = NULL;
    size_t count = 0;
    ASSERT_EQ(MT_OK, mt_hosts_parse("# empty hosts\n \t\r\n", &rules, &count, NULL));
    ASSERT(rules == NULL);
    ASSERT_EQ(0u, count);
    atomic_bool cancel = true;
    ASSERT_EQ(MT_ERR_CANCELED, mt_hosts_parse("192.0.2.1 good.test", &rules, &count, &cancel));
    ASSERT(rules == NULL);
    char *large = malloc(MT_HOSTS_MAX_LINE_BYTES + 2);
    ASSERT(large);
    memset(large, ' ', MT_HOSTS_MAX_LINE_BYTES + 1);
    large[0] = '#';
    large[MT_HOSTS_MAX_LINE_BYTES + 1] = '\0';
    ASSERT_EQ(MT_ERR_LIMIT, mt_hosts_parse(large, &rules, &count, NULL));
    ASSERT(rules == NULL);
    free(large);
    PASS();
}

TEST domain_limits_and_failed_normalization_preserve_input(void)
{
    char *name = strdup(" \tEXAMPLE.COM. \n");
    ASSERT(name);
    ASSERT_EQ(MT_OK, mt_hosts_normalize_domain(&name));
    ASSERT_STR_EQ("example.com", name);
    free(name);
    name = strdup("bad..test");
    ASSERT(name);
    char *original = name;
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_normalize_domain(&name));
    ASSERT(name == original);
    ASSERT_STR_EQ("bad..test", name);
    free(name);
    name = malloc(65);
    ASSERT(name);
    memset(name, 'a', 64); name[64] = '\0';
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_normalize_domain(&name));
    name[63] = '\0';
    ASSERT_EQ(MT_OK, mt_hosts_normalize_domain(&name));
    free(name);
    name = strdup("localhost");
    ASSERT(name);
    ASSERT_EQ(MT_OK, mt_hosts_normalize_domain(&name));
    free(name);
    name = strdup("xn--e1afmkfd.xn--p1ai");
    ASSERT(name);
    ASSERT_EQ(MT_OK, mt_hosts_normalize_domain(&name));
    free(name);
    PASS();
}

TEST address_families_are_validated_and_canonicalized(void)
{
    char *ip = strdup(" 2001:0DB8:0000:0000:0000:0000:0000:0001 ");
    ASSERT(ip);
    ASSERT_EQ(MT_OK, mt_hosts_normalize_address(&ip, AF_INET6, false));
    ASSERT_STR_EQ("2001:db8::1", ip);
    char *original = ip;
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_normalize_address(&ip, AF_INET, false));
    ASSERT(ip == original);
    free(ip);
    ip = strdup(" 192.0.2.1 ");
    ASSERT(ip);
    ASSERT_EQ(MT_OK, mt_hosts_normalize_address(&ip, AF_UNSPEC, false));
    ASSERT_STR_EQ("192.0.2.1", ip);
    free(ip);
    ip = NULL;
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_normalize_address(&ip, AF_INET, false));
    ASSERT_EQ(MT_OK, mt_hosts_normalize_address(&ip, AF_INET, true));
    ASSERT_STR_EQ("", ip);
    free(ip);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(hosts_aliases_normalization_multiple_addresses_and_ids);
    RUN_TEST(malformed_subscription_never_returns_partial_records);
    RUN_TEST(empty_cancelled_and_oversized_sources_are_distinct);
    RUN_TEST(domain_limits_and_failed_normalization_preserve_input);
    RUN_TEST(address_families_are_validated_and_canonicalized);
    GREATEST_MAIN_END();
}
