/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <assert.h>
#include <stdlib.h>

/* The other test programs check their results with assert(). If a build
 * were to compile assert() out, they would all pass without checking
 * anything. This one is built the same way and fails in that case: the
 * assignment below only happens if assert() evaluates its argument. */
int
main(int argc, char *argv[])
{
    int active = 0;

    assert((active = 1));

    return active ? EXIT_SUCCESS : EXIT_FAILURE;
}
