def requested():
    return "requested"


def unrelated():
    return "unrelated"


def schedule():
    executor.submit(requested)
