
#define _WIN32_WINNT 0x0601

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#define DNS_PORT 5300
#define UPSTREAM_PORT 53
#define UPSTREAM_DNS "8.8.8.8"

#define BUFFER_SIZE 4096
#define CACHE_SIZE 128
#define HASH_SIZE 257
#define MAX_TTLS 256

typedef struct
{
    int used;
    char domain[256];

    uint16_t type;
    uint16_t qclass;

    unsigned char response[BUFFER_SIZE];
    int response_length;

    int ttl_offsets[MAX_TTLS];
    uint32_t ttls[MAX_TTLS];
    int ttl_count;

    time_t inserted;
    uint32_t lifetime;

    int hash_next;
    int lru_prev;
    int lru_next;

} CacheEntry;

CacheEntry cache[CACHE_SIZE];
int hash_table[HASH_SIZE];

int lru_head = -1;
int lru_tail = -1;

uint64_t cache_hits = 0;
uint64_t cache_misses = 0;
uint64_t cache_evictions = 0;
uint64_t cache_expired = 0;


/* =========================================
   BASIC DNS FUNCTIONS
   ========================================= */

uint16_t read_u16(const unsigned char *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

uint32_t read_u32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

void write_u32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}


/* =========================================
   HASH FUNCTION
   FNV-1a inspired hash
   ========================================= */

/* One FNV-1a step: mix a single byte into the hash */
unsigned int fnv_mix(unsigned int hash, unsigned char byte)
{
    hash ^= byte;
    hash *= 16777619u;
    return hash;
}

unsigned int hash_function(
    const char *domain,
    uint16_t type,
    uint16_t qclass)
{
    unsigned int hash = 2166136261u;

    while (*domain)
        hash = fnv_mix(hash, (unsigned char)*domain++);

    hash = fnv_mix(hash, (unsigned char)(type >> 8));
    hash = fnv_mix(hash, (unsigned char)type);
    hash = fnv_mix(hash, (unsigned char)(qclass >> 8));
    hash = fnv_mix(hash, (unsigned char)qclass);

    return hash % HASH_SIZE;
}

/* Hash bucket of an existing cache entry */
unsigned int entry_bucket(int index)
{
    return hash_function(
        cache[index].domain,
        cache[index].type,
        cache[index].qclass
    );
}

/* Does this cache entry hold the given question? */
int entry_matches(
    const CacheEntry *entry,
    const char *domain,
    uint16_t type,
    uint16_t qclass)
{
    return entry->used &&
           entry->type == type &&
           entry->qclass == qclass &&
           strcmp(entry->domain, domain) == 0;
}


/* =========================================
   JSON EXPORT FOR WEB DASHBOARD
   ========================================= */

void json_print_string(FILE *file, const char *value)
{
    fputc('"', file);

    while (*value)
    {
        unsigned char c = (unsigned char)*value++;

        if (c == '"' || c == '\\')
        {
            fputc('\\', file);
            fputc(c, file);
        }
        else if (c < 32)
        {
            fprintf(file, "\\u%04x", c);
        }
        else
        {
            fputc(c, file);
        }
    }

    fputc('"', file);
}

void write_cache_status(void)
{
    FILE *file = fopen("build/cache_status.json", "w");

    if (!file)
    {
        printf("Could not update cache_status.json\n");
        return;
    }

    time_t now = time(NULL);
    int used = 0;

    for (int i = 0; i < CACHE_SIZE; i++)
    {
        if (cache[i].used)
            used++;
    }

    /* Statistics */
    fprintf(file,
            "{\"generated_at\":%lld,"
            "\"hits\":%llu,"
            "\"misses\":%llu,"
            "\"evictions\":%llu,"
            "\"expired\":%llu,"
            "\"used\":%d,"
            "\"capacity\":%d,",
            (long long)now,
            (unsigned long long)cache_hits,
            (unsigned long long)cache_misses,
            (unsigned long long)cache_evictions,
            (unsigned long long)cache_expired,
            used,
            CACHE_SIZE);

    /* Hash bucket occupancy */
    fprintf(file, "\"buckets\":[");

    for (int i = 0; i < HASH_SIZE; i++)
    {
        int count = 0;
        int current = hash_table[i];

        while (current != -1)
        {
            count++;
            current = cache[current].hash_next;
        }

        fprintf(file, "%s%d",
                i == 0 ? "" : ",", count);
    }

    fprintf(file, "],");

    /* Actual cache entries */
    fprintf(file, "\"entries\":[");

    int first = 1;

    for (int i = 0; i < CACHE_SIZE; i++)
    {
        if (!cache[i].used)
            continue;

        double elapsed = difftime(now, cache[i].inserted);

        uint32_t remaining =
            elapsed >= cache[i].lifetime
                ? 0
                : cache[i].lifetime - (uint32_t)elapsed;

        unsigned int bucket = entry_bucket(i);

        if (!first)
            fprintf(file, ",");

        first = 0;

        fprintf(file, "{\"domain\":");
        json_print_string(file, cache[i].domain);

        fprintf(file, ",\"type\":%u", cache[i].type);
        fprintf(file, ",\"ttl\":%u", remaining);
        fprintf(file, ",\"bucket\":%u}", bucket);
    }

    fprintf(file, "],");

    /* LRU order: MRU to LRU */
    fprintf(file, "\"lru\":[");

    int current = lru_head;
    first = 1;

    while (current != -1)
    {
        if (!first)
            fprintf(file, ",");

        first = 0;

        json_print_string(file, cache[current].domain);

        current = cache[current].lru_next;
    }

    fprintf(file, "]}");

    fclose(file);
}


/* =========================================
   HASH TABLE AND LRU INITIALIZATION
   ========================================= */

void initialize_cache(void)
{
    for (int i = 0; i < HASH_SIZE; i++)
        hash_table[i] = -1;

    for (int i = 0; i < CACHE_SIZE; i++)
    {
        cache[i].used = 0;
        cache[i].hash_next = -1;
        cache[i].lru_prev = -1;
        cache[i].lru_next = -1;
    }

    lru_head = -1;
    lru_tail = -1;

    cache_hits = 0;
    cache_misses = 0;
    cache_evictions = 0;
    cache_expired = 0;

    write_cache_status();
}


/* =========================================
   LRU DOUBLY LINKED LIST
   ========================================= */

void lru_remove(int index)
{
    int prev = cache[index].lru_prev;
    int next = cache[index].lru_next;

    if (prev != -1)
        cache[prev].lru_next = next;
    else
        lru_head = next;

    if (next != -1)
        cache[next].lru_prev = prev;
    else
        lru_tail = prev;

    cache[index].lru_prev = -1;
    cache[index].lru_next = -1;
}

void lru_move_to_front(int index)
{
    if (lru_head == index)
        return;

    if (cache[index].lru_prev != -1 ||
        cache[index].lru_next != -1 ||
        lru_tail == index)
    {
        lru_remove(index);
    }

    /* lru_prev is already -1 here (reset by lru_remove or never linked) */
    cache[index].lru_next = lru_head;

    if (lru_head != -1)
        cache[lru_head].lru_prev = index;

    lru_head = index;

    if (lru_tail == -1)
        lru_tail = index;
}


/* =========================================
   HASH TABLE OPERATIONS
   ========================================= */

void hash_remove(int index)
{
    unsigned int bucket = entry_bucket(index);

    int current = hash_table[bucket];
    int previous = -1;

    while (current != -1)
    {
        if (current == index)
        {
            if (previous == -1)
                hash_table[bucket] = cache[current].hash_next;
            else
                cache[previous].hash_next =
                    cache[current].hash_next;

            cache[current].hash_next = -1;
            return;
        }

        previous = current;
        current = cache[current].hash_next;
    }
}

void hash_insert(int index)
{
    unsigned int bucket = entry_bucket(index);

    cache[index].hash_next = hash_table[bucket];
    hash_table[bucket] = index;
}


/* =========================================
   REMOVE CACHE ENTRY
   ========================================= */

void remove_cache_entry(int index)
{
    if (index < 0 || index >= CACHE_SIZE)
        return;

    if (!cache[index].used)
        return;

    /* lru_remove already resets lru_prev / lru_next */
    hash_remove(index);
    lru_remove(index);

    cache[index].used = 0;
    cache[index].hash_next = -1;
}


/* =========================================
   DNS NAME PARSING
   ========================================= */

int skip_dns_name(
    const unsigned char *packet,
    int length,
    int offset)
{
    int steps = 0;

    while (offset < length && steps++ < 256)
    {
        unsigned char n = packet[offset];

        if ((n & 0xC0) == 0xC0)
        {
            if (offset + 1 >= length)
                return -1;

            return offset + 2;
        }

        if (n == 0)
            return offset + 1;

        /* n > 63 covers both reserved label types (0x40, 0x80) */
        if (n > 63 || offset + 1 + n > length)
            return -1;

        offset += 1 + n;
    }

    return -1;
}

int decode_domain(
    const unsigned char *packet,
    int length,
    int offset,
    char *domain,
    int *next_offset)
{
    int position = offset;
    int jumped = 0;
    int end_position = -1;
    int steps = 0;
    int used = 0;

    while (position < length && steps++ < 128)
    {
        unsigned char n = packet[position++];

        if ((n & 0xC0) == 0xC0)
        {
            if (position >= length)
                return 0;

            int pointer =
                ((n & 0x3F) << 8) | packet[position++];

            if (pointer >= length)
                return 0;

            if (!jumped)
                end_position = position;

            jumped = 1;
            position = pointer;
            continue;
        }

        if (n == 0)
        {
            if (!jumped)
                end_position = position;

            if (used == 0)
                strcpy(domain, ".");
            else
                domain[used - 1] = '\0';

            *next_offset = end_position;
            return 1;
        }

        if (n > 63 ||
            position + n > length ||
            used + n + 1 >= 256)
            return 0;

        memcpy(domain + used, packet + position, n);
        used += n;
        domain[used++] = '.';

        position += n;
    }

    return 0;
}

int get_question(
    const unsigned char *packet,
    int length,
    char *domain,
    uint16_t *type,
    uint16_t *qclass)
{
    if (length < 12 || read_u16(packet + 4) < 1)
        return 0;

    int next_offset = 0;

    if (!decode_domain(
            packet, length, 12,
            domain, &next_offset))
        return 0;

    if (next_offset + 4 > length)
        return 0;

    *type = read_u16(packet + next_offset);
    *qclass = read_u16(packet + next_offset + 2);

    for (int i = 0; domain[i]; i++)
    {
        if (domain[i] >= 'A' && domain[i] <= 'Z')
            domain[i] = (char)(domain[i] - 'A' + 'a');
    }

    return 1;
}


/* =========================================
   TTL PARSING
   ========================================= */

int parse_response_ttls(CacheEntry *entry)
{
    const unsigned char *packet = entry->response;
    int length = entry->response_length;

    if (length < 12)
        return 0;

    int offset = 12;

    uint16_t qd = read_u16(packet + 4);
    uint16_t an = read_u16(packet + 6);
    uint16_t ns = read_u16(packet + 8);
    uint16_t ar = read_u16(packet + 10);

    for (int i = 0; i < qd; i++)
    {
        offset = skip_dns_name(packet, length, offset);

        if (offset < 0 || offset + 4 > length)
            return 0;

        offset += 4;
    }

    uint32_t min_ttl = 0xFFFFFFFFu;
    uint32_t total = (uint32_t)an + ns + ar;

    if (total > MAX_TTLS)
        return 0;

    for (uint32_t i = 0; i < total; i++)
    {
        offset = skip_dns_name(packet, length, offset);

        if (offset < 0 || offset + 10 > length)
            return 0;

        uint16_t data_length =
            read_u16(packet + offset + 8);

        int ttl_offset = offset + 4;
        uint32_t ttl = read_u32(packet + ttl_offset);

        offset += 10;

        if (offset + data_length > length)
            return 0;

        entry->ttl_offsets[entry->ttl_count] = ttl_offset;
        entry->ttls[entry->ttl_count] = ttl;
        entry->ttl_count++;

        if (ttl < min_ttl)
            min_ttl = ttl;

        offset += data_length;
    }

    if (entry->ttl_count == 0 ||
        min_ttl == 0 ||
        min_ttl == 0xFFFFFFFFu)
        return 0;

    entry->lifetime = min_ttl;

    return 1;
}


/* =========================================
   HASH SEARCH + TTL EXPIRATION + LRU
   ========================================= */

/* Remove expired entries across every bucket, not only the bucket
   queried by the current DNS request. This keeps exported dashboard
   data consistent with the complete cache state. */
void expire_cache_entries(void)
{
    time_t now = time(NULL);
    int changed = 0;

    for (int i = 0; i < CACHE_SIZE; i++)
    {
        if (!cache[i].used)
            continue;

        if (difftime(now, cache[i].inserted) >= cache[i].lifetime)
        {
            printf("CACHE EXPIRED: %s\n", cache[i].domain);
            cache_expired++;
            remove_cache_entry(i);
            changed = 1;
        }
    }

    if (changed)
        write_cache_status();
}


CacheEntry *find_cache(
    const char *domain,
    uint16_t type,
    uint16_t qclass)
{
    unsigned int bucket =
        hash_function(domain, type, qclass);

    int current = hash_table[bucket];
    time_t now = time(NULL);
    int changed = 0;
    CacheEntry *found = NULL;

    while (current != -1)
    {
        int next = cache[current].hash_next;
        CacheEntry *entry = &cache[current];

        if (difftime(now, entry->inserted) >=
            entry->lifetime)
        {
            printf("CACHE EXPIRED: %s\n", entry->domain);

            cache_expired++;
            remove_cache_entry(current);
            changed = 1;
        }
        else if (entry_matches(entry, domain, type, qclass))
        {
            lru_move_to_front(current);
            found = entry;
            break;
        }

        current = next;
    }

    if (changed)
        write_cache_status();

    return found;
}


/* =========================================
   SEND DNS RESPONSES TO THE CLIENT
   ========================================= */

void send_to_client(
    SOCKET server,
    struct sockaddr_in *client,
    int client_length,
    const unsigned char *data,
    int length)
{
    sendto(
        server,
        (const char *)data,
        length,
        0,
        (struct sockaddr *)client,
        client_length
    );
}

void send_cached(
    SOCKET server,
    struct sockaddr_in *client,
    int client_length,
    const unsigned char *query,
    CacheEntry *entry)
{
    unsigned char answer[BUFFER_SIZE];

    memcpy(answer, entry->response, entry->response_length);

    answer[0] = query[0];
    answer[1] = query[1];

    uint32_t age =
        (uint32_t)difftime(time(NULL), entry->inserted);

    for (int i = 0; i < entry->ttl_count; i++)
    {
        uint32_t remaining =
            entry->ttls[i] > age
                ? entry->ttls[i] - age
                : 0;

        write_u32(
            answer + entry->ttl_offsets[i],
            remaining
        );
    }

    send_to_client(
        server,
        client,
        client_length,
        answer,
        entry->response_length
    );
}


/* =========================================
   FORWARD DNS QUERY
   ========================================= */

int forward_query(
    const unsigned char *query,
    int query_length,
    unsigned char *response,
    int *response_length)
{
    SOCKET upstream =
        socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    if (upstream == INVALID_SOCKET)
        return 0;

    DWORD timeout = 3500;

    setsockopt(
        upstream,
        SOL_SOCKET,
        SO_RCVTIMEO,
        (const char *)&timeout,
        sizeof(timeout)
    );

    struct sockaddr_in dns_server;
    memset(&dns_server, 0, sizeof(dns_server));

    dns_server.sin_family = AF_INET;
    dns_server.sin_port = htons(UPSTREAM_PORT);

    if (inet_pton(
            AF_INET,
            UPSTREAM_DNS,
            &dns_server.sin_addr) != 1)
    {
        closesocket(upstream);
        return 0;
    }

    int sent = sendto(
        upstream,
        (const char *)query,
        query_length,
        0,
        (struct sockaddr *)&dns_server,
        sizeof(dns_server)
    );

    if (sent == SOCKET_ERROR || sent != query_length)
    {
        closesocket(upstream);
        return 0;
    }

    struct sockaddr_in from;
    int from_length = sizeof(from);

    int received = recvfrom(
        upstream,
        (char *)response,
        BUFFER_SIZE,
        0,
        (struct sockaddr *)&from,
        &from_length
    );

    closesocket(upstream);

    if (received == SOCKET_ERROR || received < 12)
        return 0;

    /* Basic upstream response validation */
    if (from.sin_addr.s_addr != dns_server.sin_addr.s_addr ||
        from.sin_port != dns_server.sin_port ||
        read_u16(response) != read_u16(query) ||
        !(read_u16(response + 2) & 0x8000))
    {
        return 0;
    }

    *response_length = received;

    return 1;
}


/* =========================================
   CACHE INSERTION + LRU EVICTION
   ========================================= */

void cache_response(
    const char *domain,
    uint16_t type,
    uint16_t qclass,
    const unsigned char *packet,
    int packet_length)
{
    if (packet_length < 12 ||
        packet_length > BUFFER_SIZE)
        return;

    uint16_t flags = read_u16(packet + 2);

    /* Cache only complete, successful responses:
       QR set, TC (truncated) clear, RCODE = 0 */
    if ((flags & 0x8000) == 0 ||
        (flags & 0x0200) != 0 ||
        (flags & 0x000F) != 0)
        return;

    CacheEntry temp;
    memset(&temp, 0, sizeof(temp));

    memcpy(temp.response, packet, packet_length);
    temp.response_length = packet_length;

    if (!parse_response_ttls(&temp))
        return;

    unsigned int bucket =
        hash_function(domain, type, qclass);

    /* Replace an existing entry for the same question */
    for (int current = hash_table[bucket];
         current != -1;
         current = cache[current].hash_next)
    {
        if (entry_matches(&cache[current], domain, type, qclass))
        {
            remove_cache_entry(current);
            break;
        }
    }

    int slot = -1;

    for (int i = 0; i < CACHE_SIZE; i++)
    {
        if (!cache[i].used)
        {
            slot = i;
            break;
        }
    }

    if (slot == -1)
    {
        slot = lru_tail;

        if (slot == -1)
            return;

        printf("LRU EVICTION: Removing %s\n",
               cache[slot].domain);

        cache_evictions++;
        remove_cache_entry(slot);
    }

    temp.used = 1;

    strncpy(
        temp.domain,
        domain,
        sizeof(temp.domain) - 1
    );

    temp.domain[sizeof(temp.domain) - 1] = '\0';

    temp.type = type;
    temp.qclass = qclass;
    temp.inserted = time(NULL);

    temp.hash_next = -1;
    temp.lru_prev = -1;
    temp.lru_next = -1;

    cache[slot] = temp;

    hash_insert(slot);
    lru_move_to_front(slot);

    printf("CACHE INSERT: %s\n", domain);

    write_cache_status();
}


/* =========================================
   MAIN FUNCTION
   ========================================= */

int main(void)
{
    WSADATA wsa;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        printf("Winsock initialization failed.\n");
        return 1;
    }

    initialize_cache();

    SOCKET server =
        socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    if (server == INVALID_SOCKET)
    {
        printf("Socket creation failed: %d\n",
               WSAGetLastError());

        WSACleanup();
        return 1;
    }

    struct sockaddr_in local_address;
    memset(&local_address, 0, sizeof(local_address));

    local_address.sin_family = AF_INET;
    local_address.sin_port = htons(DNS_PORT);
    local_address.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);

    if (bind(
            server,
            (struct sockaddr *)&local_address,
            sizeof(local_address)) == SOCKET_ERROR)
    {
        printf("Bind failed: %d\n", WSAGetLastError());

        closesocket(server);
        WSACleanup();

        return 1;
    }

    printf("====================================\n");
    printf("       DNS CACHING RESOLVER\n");
    printf("====================================\n");

    printf("Local server: 127.0.0.1:%d\n", DNS_PORT);
    printf("Upstream DNS: %s\n", UPSTREAM_DNS);
    printf("Cache Algorithm: Hash Table + LRU\n");
    printf("Cache Capacity: %d entries\n", CACHE_SIZE);
    printf("Server is running...\n\n");

    while (1)
    {
        unsigned char query[BUFFER_SIZE];
        unsigned char response[BUFFER_SIZE];

        struct sockaddr_in client;
        int client_length = sizeof(client);

        int received = recvfrom(
            server,
            (char *)query,
            BUFFER_SIZE,
            0,
            (struct sockaddr *)&client,
            &client_length
        );

        if (received == SOCKET_ERROR)
        {
            printf("Receive error: %d\n",
                   WSAGetLastError());
            continue;
        }

        char domain[256];
        uint16_t type, qclass;

        if (!get_question(
                query,
                received,
                domain,
                &type,
                &qclass))
        {
            printf("Invalid DNS query received.\n");
            continue;
        }

        printf("Domain: %s | Type: %u\n",
               domain, type);

        /* Sweep the full cache so expired entries disappear from
           every exported hash bucket and LRU view. */
        expire_cache_entries();

        CacheEntry *entry =
            find_cache(domain, type, qclass);

        if (entry != NULL)
        {
            cache_hits++;
            write_cache_status();

            printf("CACHE HIT: %s\n\n", domain);

            send_cached(
                server,
                &client,
                client_length,
                query,
                entry
            );

            continue;
        }

        cache_misses++;
        write_cache_status();

        printf("CACHE MISS: %s\n", domain);
        printf("Forwarding request to upstream DNS...\n");

        int response_length = 0;

        if (!forward_query(
                query,
                received,
                response,
                &response_length))
        {
            printf("Upstream DNS timeout or error.\n\n");
            continue;
        }

        /* forward_query() already verified that the response ID
           equals the query ID, so it can be sent back unchanged. */
        send_to_client(
            server,
            &client,
            client_length,
            response,
            response_length
        );

        cache_response(
            domain,
            type,
            qclass,
            response,
            response_length
        );

        printf("Response sent to client.\n\n");
    }

    closesocket(server);
    WSACleanup();

    return 0;
}
