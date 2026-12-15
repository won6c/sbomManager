/* Emits a JSON array of numeric samples read from stdin (serializer path, no parsing, no objects). */
#include <stdio.h>
#include <json-c/json.h>
int main(void) {
    struct json_object *arr = json_object_new_array();
    double d;
    while (scanf("%lf", &d) == 1) {
        if (d == (int)d) json_object_array_add(arr, json_object_new_int((int)d));
        else json_object_array_add(arr, json_object_new_double(d));
    }
    json_object_array_add(arr, json_object_new_boolean(1));
    json_object_array_add(arr, json_object_new_string("end"));
    puts(json_object_to_json_string(arr));
    json_object_put(arr);
    return 0;
}
