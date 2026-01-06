# Patterns explanation

This is an explanation for the fields of our created patterns. All patterns were designed for python with possibly other frameworks;

## 1. SQL Injection

This pattern was done for an application using django and mysqlclient. This vulnerability happens when the application executes unexpected sql commands.

### 1.1 Sources

```python
["GET", "POST", "COOKIES"]
```

These are three untrusted sources from requests that can get strings from user input;

### 1.2 Sanitizers

```python
"escape_string"
```

Standard sanitizer from MySQL driver for Django;

### 1.3 Sinks

```python
"raw"
```

Django method from objects for executing strings as sql queries;

## 2. Reflected XSS

Reflected Cross-Site Scripting (XSS) is a vulnerability where malicious script is "reflected" off a web application to the victim’s browser. This pattern was designed for Django;

### 2.1 Sources

```python
["GET", "POST", "META"]
```

These are three untrusted sources from requests that can get strings from user input;

### 2.2 Sanitizers

```python
"strip_tags"
```

Standard sanitizer from django.utils.html.strip_tags;

### 2.3 Sinks

```python
"HttpResponse"
```

Django method for executing strings as sql queries;

## 3. Command Injection

This is a vulnerability where the attacker executes commands on the target machine;

### 3.1 Sources

```python
["argv"]
```

Method from sys that gets arguments;

### 3.2 Sanitizers

```python
"quote"
```

Standard sanitizer from shlex;

### 3.3 Sinks

```python
["system", "popen"]
```

Os methods for executing commands;

## 4. Path Traversal

Path Traversal happens when an attacker uses characters like ../ to access files outside the intended directory. This pattern was designed for flask;

### 4.1 Sources

```python
["files", "args"]
```

Method from request that gets arguments or reads files;

### 4.2 Sanitizers

```python
["secure_filename", "basename"]
```

The first is a sanitizer from werkzeug.utils and the second from os.path;

### 4.3 Sinks

```python
["open", "send_file"]
```

Os and flask method for opening files;

## 5. Unsafe Deserialization

Unsafe deserialization often leads to Remote Code Execution (RCE), where an attacker can execute arbitrary commands just by sending a crafted object;

### 5.1 Sources

```python
["recv", "base64_decode"]
```

Methods from request and base64;

### 5.2 Sanitizers

Sanitizers aren't common for this type of vulnerability;

### 5.3 Sinks

```python
"loads"
```

Pickle method to serialize object;
