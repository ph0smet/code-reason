from missing_library import decode


def tainted(value):
    return decode(value)


def clean():
    return decode("fixed")


def repeated(value):
    tainted = decode(value)
    return decode("fixed")
